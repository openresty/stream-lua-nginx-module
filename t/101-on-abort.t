# vim:set ft= ts=4 sw=4 et fdm=marker:

use Cwd qw(abs_path);
use File::Basename qw(dirname);
use Test::Nginx::Socket::Lua::Stream;use t::StapThread;

our $GCScript = <<_EOC_;
$t::StapThread::GCScript

F(ngx_http_lua_check_broken_connection) {
    println("lua check broken conn")
}

F(ngx_http_lua_request_cleanup) {
    println("lua req cleanup")
}
_EOC_

our $StapScript = $t::StapThread::StapScript;

repeat_each(2);

plan tests => repeat_each() * (blocks() * 4 + 28);

$ENV{TEST_NGINX_RESOLVER} ||= '8.8.8.8';
$ENV{TEST_NGINX_MEMCACHED_PORT} ||= '11211';
$ENV{TEST_NGINX_REDIS_PORT} ||= '6379';
$ENV{TEST_NGINX_CERT_DIR} ||= dirname(abs_path(__FILE__));
$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

#no_shuffle();
no_long_string();
run_tests();

__DATA__

=== TEST 1: ignore the client abort event in the user callback
--- stream_server_config
    lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
        end)

        if not ok then
            error("cannot set on_abort: " .. err)
        end

        ngx.sleep(0.7)
        ngx.log(ngx.NOTICE, "main handler done")
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out_like chop
^create 2 in 1
lua check broken conn
terminate 2: ok
(?:lua check broken conn
)?terminate 1: ok
delete thread 2
delete thread 1
lua req cleanup

--- timeout: 0.2
--- abort
--- wait: 0.7
--- stream_response
receive stream response error: timeout
--- no_error_log
[error]
--- error_log
stream client prematurely closed connection
on abort called
main handler done



=== TEST 2: abort in the user callback
--- stream_server_config
    lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
            ngx.exit(444)
        end)

        if not ok then
            error("cannot set on_abort: " .. err)
        end

        ngx.sleep(0.7)
        ngx.log(ngx.NOTICE, "main handler done")
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
create 2 in 1
lua check broken conn
terminate 2: ok
lua req cleanup
delete thread 2
delete thread 1

--- timeout: 0.2
--- wait: 0.1
--- abort
--- stream_response
receive stream response error: timeout
--- no_error_log
[error]
main handler done
--- error_log
stream client prematurely closed connection
on abort called



=== TEST 3: accessing cosocket in callback
--- stream_server_config
    lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
            local sock = ngx.socket.tcp()
            local ok, err = sock:connect("127.0.0.1", $TEST_NGINX_REDIS_PORT)
            if not ok then
                ngx.log(ngx.ERR, "failed to connect to redis: ", err)
                ngx.exit(499)
            end
            local bytes, err = sock:send("flushall\r\n")
            if not bytes then
                ngx.log(ngx.ERR, "failed to send query: ", err)
                ngx.exit(499)
            end

            local res, err = sock:receive()
            if not res then
                ngx.log(ngx.ERR, "failed to receive: ", err)
                ngx.exit(499)
            end
            ngx.log(ngx.NOTICE, "callback done: ", res)
            ngx.exit(499)
        end)

        if not ok then
            error("cannot set on_abort: " .. err)
        end

        ngx.sleep(0.7)
        ngx.log(ngx.NOTICE, "main handler done")
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
create 2 in 1
lua check broken conn
terminate 2: ok
lua req cleanup
delete thread 2
delete thread 1

--- timeout: 0.2
--- abort
--- wait: 0.5
--- stream_response
receive stream response error: timeout
--- no_error_log
[error]
main handler done
--- error_log
stream client prematurely closed connection
on abort called
callback done: +OK



=== TEST 4: ignore the client abort event in the user callback (no check)
--- stream_server_config
        lua_check_client_abort off;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
        end)

        if not ok then
            ngx.say("cannot set on_abort: ", err)
            return
        end

        ngx.sleep(0.7)
        ngx.log(ngx.NOTICE, "main handler done")
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
terminate 1: ok
delete thread 1
lua req cleanup

--- timeout: 0.2
--- abort
--- stream_response
cannot set on_abort: lua_check_client_abort is off
--- no_error_log
stream client prematurely closed connection
on abort called
main handler done



=== TEST 5: regsiter on_abort callback but no client abortion
--- stream_server_config
        lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
        end)

        if not ok then
            error("cannot set on_abort: " .. err)
        end

        ngx.say("done")
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
create 2 in 1
terminate 1: ok
delete thread 1
lua req cleanup
delete thread 2

--- stream_response
done
--- no_error_log
[error]
stream client prematurely closed connection
on abort called
main handler done



=== TEST 6: ignore the client abort event in the user callback (uthread)
--- stream_server_config
        lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
        end)

        if not ok then
            error("cannot set on_abort: " .. err)
        end

        ngx.thread.spawn(function ()
            ngx.sleep(0.7)
            ngx.log(ngx.NOTICE, "main handler done")
        end)
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
create 2 in 1
create 3 in 1
spawn user thread 3 in 1
terminate 1: ok
delete thread 1
lua check broken conn
terminate 2: ok
delete thread 2
terminate 3: ok
delete thread 3
lua req cleanup

--- timeout: 0.2
--- abort
--- wait: 0.7
--- stream_response
receive stream response error: timeout
--- no_error_log
[error]
--- error_log
stream client prematurely closed connection
on abort called
main handler done



=== TEST 7: abort in the user callback (uthread)
--- stream_server_config
    lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
            ngx.exit(444)
        end)

        if not ok then
            error("cannot set on_abort: " .. err)
        end

        ngx.thread.spawn(function ()
            ngx.sleep(0.7)
            ngx.log(ngx.NOTICE, "main handler done")
        end)
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
create 2 in 1
create 3 in 1
spawn user thread 3 in 1
terminate 1: ok
delete thread 1
lua check broken conn
terminate 2: ok
lua req cleanup
delete thread 2
delete thread 3

--- timeout: 0.2
--- wait: 0.1
--- abort
--- stream_response
receive stream response error: timeout
--- no_error_log
[error]
main handler done
--- error_log
stream client prematurely closed connection
on abort called



=== TEST 8: regsiter on_abort callback but no client abortion (uthread)
--- stream_server_config
        lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
        end)

        if not ok then
            error("cannot set on_abort: " .. err)
        end

        ngx.thread.spawn(function ()
            ngx.sleep(0.1)
            ngx.say("done")
        end)
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
create 2 in 1
create 3 in 1
spawn user thread 3 in 1
terminate 1: ok
delete thread 1
terminate 3: ok
delete thread 3
lua req cleanup
delete thread 2

--- stream_response
done
--- no_error_log
[error]
stream client prematurely closed connection
on abort called
main handler done



=== TEST 9: regsiter on_abort callback multiple times
--- stream_server_config
        lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
        end)

        if not ok then
            ngx.say("1: cannot set on_abort: " .. err)
            return
        end

        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
        end)

        if not ok then
            ngx.say("2: cannot set on_abort: " .. err)
            return
        end

        ngx.thread.spawn(function ()
            ngx.sleep(0.1)
            ngx.say("done")
        end)
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
create 2 in 1
terminate 1: ok
delete thread 1
lua req cleanup
delete thread 2

--- stream_response
2: cannot set on_abort: duplicate call

--- no_error_log
[error]



=== TEST 10: regsiter on_abort callback but no client abortion (2 uthreads and 1 pending)
--- stream_server_config
    lua_check_client_abort on;
    content_by_lua_block {
        local ok, err = ngx.on_abort(function ()
            ngx.log(ngx.NOTICE, "on abort called")
        end)

        if not ok then
            error("cannot set on_abort: " .. err)
        end

        ngx.thread.spawn(function ()
            ngx.sleep(0.1)
            ngx.say("done")
            ngx.exit(200)
        end)

        ngx.thread.spawn(function ()
            ngx.sleep(100)
        end)
    }
--- stap2 eval: $::StapScript
--- stap eval: $::GCScript
--- stap_out
create 2 in 1
create 3 in 1
spawn user thread 3 in 1
create 4 in 1
spawn user thread 4 in 1
terminate 1: ok
delete thread 1
terminate 3: ok
lua req cleanup
delete thread 2
delete thread 3
delete thread 4

--- wait: 0.5
--- stream_response
done
--- no_error_log
[error]
stream client prematurely closed connection
on abort called
main handler done



=== TEST 11: TLS close_notify observed by receive triggers on_abort before TCP close
--- stream_config
    lua_shared_dict aborts 64k;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;

        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            local id = ngx.var.connection
            local result
            assert(ngx.on_abort(function()
                assert(ngx.shared.aborts:set(id, assert(result)))
                ngx.exit(200)
            end))

            ngx.say(id)
            local data, err = sock:receive(1)
            result = data or err
            ngx.sleep(5)
        }
    }
--- stream_server_config
    content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int SSL_shutdown(void *ssl);"

        for _, payload in ipairs({ "", "x" }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            assert(sock:sslhandshake(false))
            local id = assert(sock:receive())

            if payload ~= "" then
                assert(sock:send(payload))
            end

            -- Keep TCP open until the callback reports the receive result.
            assert(ffi.C.SSL_shutdown(assert(sock:getsslpointer())) == 0)
            local deadline = ngx.now() + 1
            while not ngx.shared.aborts:get(id) do
                assert(ngx.now() < deadline, "missing abort callback")
                ngx.sleep(0.01)
            end

            ngx.say(ngx.shared.aborts:get(id))
            assert(sock:close())
        end
    }
--- stream_response
client aborted
x
--- no_error_log
[error]
[alert]



=== TEST 12: on_abort runs after receive returns the final TCP byte
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        lua_socket_buffer_size 1;

        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            local data
            assert(ngx.on_abort(function()
                ngx.say("on_abort: ", assert(data))
                ngx.exit(200)
            end))

            ngx.say("ready")
            assert(ngx.flush(true))
            local first = assert(sock:receive(1))
            -- Leave the second byte queued while the abort monitor runs.
            ngx.sleep(0)
            ngx.say(first, assert(sock:receive(1)))
            assert(ngx.flush(true))

            data = assert(sock:receive(1))
            ngx.sleep(5)
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        sock:settimeout(1000)
        assert(sock:receive() == "ready")
        assert(sock:send("ab"))
        assert(sock:receive() == "ab")
        assert(sock:send("x"))
        assert(sock:shutdown("send"))
        ngx.say(assert(sock:receive()))
        assert(sock:close())
    }
--- stream_response
on_abort: x
--- no_error_log
[error]
[alert]



=== TEST 13: on_abort after a partial line read and a TCP FIN
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        listen "unix:$TEST_NGINX_HTML_DIR/abort.sock";
        lua_check_client_abort on;
        lua_socket_max_line_size 4;
        lua_socket_buffer_size 1;
        lua_socket_log_errors off;

        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            local partial
            assert(ngx.on_abort(function()
                ngx.say("on_abort: ", assert(partial))
                ngx.exit(200)
            end))

            local mode = assert(sock:receive(1))
            ngx.say("ready")
            assert(ngx.flush(true))
            local line, err
            line, err, partial = sock:receive()
            assert(line == nil and err == "line too long", err)
            if mode == "d" or mode == "u" then
                -- Give the monitor a turn while the last byte is still queued.
                ngx.sleep(0)
                ngx.say("waiting: ", partial)
                assert(ngx.flush(true))
            end

            ngx.sleep(5)
        }
    }
--- stream_server_config
    content_by_lua_block {
        for _, mode in ipairs({ "empty", "queued", "delayed", "unix" }) do
            local sock
            if mode == "unix" then
                sock = assert(ngx.socket.connect("unix:$TEST_NGINX_HTML_DIR/abort.sock"))
            else
                sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            end

            sock:settimeout(1000)
            assert(sock:send(mode:sub(1, 1)))
            assert(sock:receive() == "ready")
            assert(sock:send(mode == "empty" and "abcde" or "abcdef"))
            if mode == "delayed" or mode == "unix" then
                ngx.say(assert(sock:receive()))
            end

            assert(sock:shutdown("send"))
            ngx.say(assert(sock:receive()))
            assert(sock:close())
        end
    }
--- stream_response
on_abort: abcd
on_abort: abcd
waiting: abcd
on_abort: abcd
waiting: abcd
on_abort: abcd
--- no_error_log
[error]
[alert]



=== TEST 14: proxy_pass receives buffered and queued bytes after a preread line error
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        lua_socket_buffer_size 2;
        lua_socket_max_line_size 4;
        lua_socket_log_errors off;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say("ready")
            assert(ngx.flush(true))
            local res, err, partial = sock:receive()
            assert(res == nil and err == "line too long" and partial == "abcd")
            ngx.sleep(0)
        }
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.say(assert(assert(ngx.req.socket()):receive(3)))
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        sock:settimeout(1000)
        assert(sock:receive() == "ready")
        assert(sock:send("abcdeFGH"))
        ngx.say(assert(sock:receive()))
        assert(sock:close())
    }
--- stream_response
FGH
--- no_error_log
[error]
[alert]



=== TEST 15: a returning preread abort callback preserves all input for a rate-limited proxy
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        lua_socket_buffer_size 1;
        lua_socket_max_line_size 4;
        preread_buffer_size 4;
        lua_socket_log_errors off;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local aborted = false
            assert(ngx.on_abort(function() aborted = true end))

            local mode = assert(sock:receive(1))
            if mode == "c" then
                local reader = ngx.thread.spawn(function() return sock:receive(1) end)
                assert(ngx.thread.kill(reader))
            end

            ngx.say("ready")
            assert(ngx.flush(true))
            if mode == "l" then
                local line, err, partial = sock:receive()
                assert(line == nil and err == "line too long" and partial == "abcd")
            end

            local deadline = ngx.now() + 2
            while not aborted do
                assert(ngx.now() < deadline, "missing abort callback")
                ngx.sleep(0.01)
            end
        }
        proxy_half_close on;
        proxy_buffer_size 8;
        proxy_upload_rate 16;
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say(assert(sock:receive("*a")))
        }
    }
--- stream_server_config
    content_by_lua_block {
        for _, mode in ipairs({ "c", "l" }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            sock:settimeout(4500)
            assert(sock:send(mode))
            assert(sock:receive() == "ready")
            local prefix = mode == "l" and "abcde" or ""
            assert(sock:send(prefix .. "abcdefghijklmnopqrstuvwx"))
            assert(sock:shutdown("send"))
            ngx.say(assert(sock:receive()))
            assert(sock:close())
        end
    }
--- timeout: 10
--- stream_response
abcdefghijklmnopqrstuvwx
abcdefghijklmnopqrstuvwx
--- no_error_log
[error]
[alert]
--- skip_nginx: 4: < 1.21.4



=== TEST 16: TLS close_notify after a terminal line error wakes on_abort while TCP stays open
--- stream_config
    lua_shared_dict done 64k;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        lua_socket_buffer_size 1;
        lua_socket_max_line_size 4;
        lua_socket_log_errors off;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            local id = ngx.var.connection
            assert(ngx.on_abort(function()
                assert(ngx.shared.done:set(id, true))
                ngx.exit(200)
            end))
            ngx.say(id)
            local line, err, partial = sock:receive()
            assert(line == nil and err == "line too long" and partial == "abcd")
            ngx.say(partial)
            ngx.sleep(5)
        }
    }
--- stream_server_config
    content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int SSL_shutdown(void *ssl);"
        for _, payload in ipairs({ "abcde", "abcdef" }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            assert(sock:sslhandshake(false))
            local id = assert(sock:receive())
            assert(sock:send(payload))
            assert(sock:receive() == "abcd")
            assert(not ngx.shared.done:get(id))
            assert(ffi.C.SSL_shutdown(assert(sock:getsslpointer())) == 0)
            local deadline = ngx.now() + 1
            while not ngx.shared.done:get(id) do
                assert(ngx.now() < deadline, "missing TLS abort callback")
                ngx.sleep(0.01)
            end
            ngx.say("on_abort")
            assert(sock:close())
        end
    }
--- stream_response
on_abort
on_abort
--- no_error_log
[error]
[alert]



=== TEST 17: TLS close_notify after consuming the entire preread buffer
--- stream_config
    lua_shared_dict done 64k;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        preread_buffer_size 5;
        lua_socket_buffer_size 1;
        lua_socket_max_line_size 4;
        lua_socket_log_errors off;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local id = ngx.var.connection
            assert(ngx.on_abort(function()
                assert(ngx.shared.done:set(id, true))
                ngx.exit(200)
            end))

            assert(sock:peek(5) == "abcde")
            local line, err, partial = sock:receive()
            assert(line == nil and err == "line too long" and partial == "abcd")
            ngx.say(id)
            ngx.sleep(5)
        }
        return done;
    }
--- stream_server_config
    content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int SSL_shutdown(void *ssl);"
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        assert(sock:sslhandshake(false))
        assert(sock:send("abcde"))
        local id = assert(sock:receive())
        assert(not ngx.shared.done:get(id))
        assert(ffi.C.SSL_shutdown(assert(sock:getsslpointer())) == 0)

        local deadline = ngx.now() + 1
        while not ngx.shared.done:get(id) do
            assert(ngx.now() < deadline, "missing TLS abort callback")
            ngx.sleep(0.01)
        end

        ngx.say("on_abort")
        assert(sock:close())
    }
--- stream_response
on_abort
--- no_error_log
[error]
[alert]



=== TEST 18: TLS abort after a partial preread preserves the unread bytes for proxy_pass
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        preread_buffer_size 6;
        lua_socket_max_line_size 4;
        lua_socket_log_errors off;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local aborted = false
            assert(ngx.on_abort(function() aborted = true end))

            assert(sock:peek(6) == "abcdef")
            local line, err, partial = sock:receive()
            assert(line == nil and err == "line too long" and partial == "abcd")
            ngx.say("ready")

            local deadline = ngx.now() + 2
            while not aborted do
                assert(ngx.now() < deadline, "missing TLS abort callback")
                ngx.sleep(0.01)
            end
        }
        proxy_half_close on;
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.print(assert(sock:receive("*a")))
        }
    }
--- stream_server_config
    content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int SSL_shutdown(void *ssl);"

        for _, extra in ipairs({ "", "gh" }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            assert(sock:sslhandshake(false))
            sock:settimeout(3000)
            assert(sock:send("abcdef"))
            assert(sock:receive() == "ready")
            if extra ~= "" then
                assert(sock:send(extra))
            end

            assert(ffi.C.SSL_shutdown(assert(sock:getsslpointer())) == 0)
            ngx.say(assert(sock:receive("*a")))
            assert(sock:close())
        end
    }
--- stream_response
f
fgh
--- no_error_log
[error]
[alert]
--- skip_nginx: 4: < 1.21.4



=== TEST 19: a short prefix survives a bounded line error and a later ssl_preread peek
--- stream_config
    preread_by_lua_no_postpone on;
    lua_shared_dict handoff 64k;

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        ssl_preread on;
        lua_socket_max_line_size 4;
        lua_socket_log_errors off;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say("ready")
            assert(ngx.flush(true))
            if ngx.shared.handoff:get("peek") then
                assert(sock:peek(1) == "X")
            end

            assert(sock:receive(1) == "X")
            local res, err, partial = sock:receive()
            assert(res == nil and err == "line too long" and partial == "abcd")
            ngx.say("next")
            assert(ngx.flush(true))
            return ngx.exit(ngx.DECLINED)
        }
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.say(assert(assert(ngx.req.socket()):receive()))
        }
    }
--- stream_server_config
    content_by_lua_block {
        for _, peek in ipairs({ false, true }) do
            assert(ngx.shared.handoff:set("peek", peek))
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            sock:settimeout(1000)
            assert(sock:receive() == "ready")
            assert(sock:send("Xabcdeabc"))
            assert(sock:receive() == "next")
            assert(sock:send("defgh\n"))
            ngx.say(assert(sock:receive()))
            assert(sock:close())
        end
    }
--- stream_response
abcdefgh
abcdefgh
--- no_error_log
[error]
[alert]



=== TEST 20: default preread order consumes a peeked line exactly once
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        lua_socket_max_line_size 4;
        lua_socket_log_errors off;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say("ready")
            assert(ngx.flush(true))
            assert(sock:peek(1) == "X")
            assert(sock:receive(1) == "X")
            local res, err, partial = sock:receive()
            assert(res == nil and err == "line too long" and partial == "abcd")
            ngx.say("next")
            assert(ngx.flush(true))
            return ngx.exit(ngx.DECLINED)
        }
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say(assert(sock:receive()))
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        sock:settimeout(1000)
        assert(sock:receive() == "ready")
        assert(sock:send("Xabcdeabc"))
        assert(sock:receive() == "next")
        assert(sock:send("defgh\n"))
        ngx.say(assert(sock:receive()))
    }
--- stream_response
abcdefgh
--- no_error_log
[error]
[alert]



=== TEST 21: buffered delimiter reads preserve the following frames for preread
--- stream_config
    preread_by_lua_no_postpone on;

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        ssl_preread on;
        lua_socket_buffer_size 4096;
        lua_socket_max_line_size 4;
        lua_socket_log_errors off;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say("ready")
            assert(ngx.flush(true))
            local read = assert(sock:receiveuntil("abab"))
            assert(read() == string.rep("x", 4094))

            -- A mismatching byte releases a partial delimiter for a sized read.
            read = assert(sock:receiveuntil("abc"))
            assert(read(1) == "ab")
            assert(sock:receive(1) == "X")
            local res, err, partial = sock:receive()
            assert(res == nil and err == "line too long" and partial == "abcd")
            ngx.say("next")
            assert(ngx.flush(true))
            return ngx.exit(ngx.DECLINED)
        }
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say(assert(sock:receive()))
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        sock:settimeout(1000)
        assert(sock:receive() == "ready")
        assert(sock:send(string.rep("x", 4094) .. "abababXabcdeabc"))
        assert(sock:receive() == "next")
        assert(sock:send("defgh\n"))
        ngx.say(assert(sock:receive()))
    }
--- stream_response
abcdefgh
--- no_error_log
[error]
[alert]



=== TEST 22: proxy_pass receives bytes following a preread delimiter
--- stream_config
    preread_by_lua_no_postpone on;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        ssl_preread on;
        lua_check_client_abort on;
        lua_socket_log_errors off;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say("ready")
            assert(ngx.flush(true))
            local mode = assert(sock:receive(1))
            if mode == "s" then
                local read = assert(sock:receiveuntil("aab"))
                assert(read(1) == "a")
                read = nil
                sock = nil
                collectgarbage("collect")

            else
                local read = assert(sock:receiveuntil("|"))
                assert(read() == "alpha")
            end
            ngx.say("next")
            assert(ngx.flush(true))
            return ngx.exit(ngx.DECLINED)
        }
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.say(assert(sock:receive()))
        }
    }
--- stream_server_config
    content_by_lua_block {
        for _, input in ipairs({ "dalpha|abc", "saaaabc" }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            sock:settimeout(1000)
            assert(sock:receive() == "ready")
            assert(sock:send(input))
            assert(sock:receive() == "next")
            assert(sock:send("defgh\n"))
            ngx.say(assert(sock:receive()))
            assert(sock:close())
        end
    }
--- stream_response
abcdefgh
aaabcdefgh
--- no_error_log
[error]
[alert]



=== TEST 23: a later preread handler can fill the space freed by a delimiter read
--- stream_config
    preread_by_lua_no_postpone on;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        ssl_preread on;
        preread_buffer_size 8;
        lua_socket_buffer_size 2;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            assert(sock:peek(8))
            local read = assert(sock:receiveuntil("|"))
            ngx.say(assert(read()))
            return ngx.exit(ngx.DECLINED)
        }
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        log_by_lua_block {
            ngx.log(ngx.NOTICE, "router bytes received: ", ngx.var.bytes_received)
        }
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.say(assert(assert(ngx.req.socket()):receive()))
        }
    }
--- stream_server_config
    content_by_lua_block {
        -- Exercise a delimiter at the end and in the middle of a cosocket buffer.
        for _, input in ipairs({ "123|abcd", "1234|abc" }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            assert(sock:sslhandshake(false))
            sock:settimeout(1000)
            assert(sock:send(input))
            ngx.say(assert(sock:receive()))
            assert(sock:send("ef\n"))
            ngx.say(assert(sock:receive()))
            assert(sock:close())
        end
    }
--- stream_response
123
abcdef
1234
abcef
--- grep_error_log eval: qr/router bytes received: \d+/
--- grep_error_log_out
router bytes received: 11
router bytes received: 11
--- no_error_log
[error]
[alert]



=== TEST 24: TLS close_notify arrives after a successful receive returns to Lua
--- stream_config
    lua_shared_dict state 64k;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            local id = ngx.var.connection
            assert(ngx.on_abort(function()
                assert(ngx.shared.state:set(id .. ":closed", true))
                ngx.exit(200)
            end))

            assert(sock:receive(1) == "x")
            ngx.say(id)
            while not ngx.shared.state:get(id .. ":sent") do
                ngx.sleep(0.01)
            end
            ngx.sleep(0)
            ngx.say(assert(sock:receive(4)))
            ngx.sleep(5)
        }
    }
--- stream_server_config
    content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int SSL_shutdown(void *ssl);"
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        assert(sock:sslhandshake(false))
        sock:settimeout(1000)
        assert(sock:send("x"))
        local id = assert(sock:receive())
        assert(sock:send("more"))
        assert(ngx.shared.state:set(id .. ":sent", true))
        ngx.say(assert(sock:receive()))
        assert(not ngx.shared.state:get(id .. ":closed"))
        assert(ffi.C.SSL_shutdown(assert(sock:getsslpointer())) == 0)
        local deadline = ngx.now() + 1
        while not ngx.shared.state:get(id .. ":closed") do
            assert(ngx.now() < deadline, "missing TLS abort callback")
            ngx.sleep(0.01)
        end
        ngx.say("on_abort")
        assert(sock:close())
    }
--- stream_response
more
on_abort
--- no_error_log
[error]
[alert]



=== TEST 25: on_abort wakes a TCP reader with unread input after a successful receive
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        lua_socket_buffer_size 1;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            local aborted = assert(require("ngx.semaphore").new())
            assert(ngx.on_abort(function() aborted:post() end))
            assert(sock:receive(1) == "a")
            ngx.say("ready")
            assert(ngx.flush(true))
            assert(aborted:wait(1), "missing TCP abort callback")
            ngx.say(assert(sock:receive(1)))
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        assert(sock:send("ab"))
        assert(sock:receive() == "ready")
        assert(sock:shutdown("send"))
        ngx.say(assert(sock:receive()))
    }
--- stream_response
b
--- no_error_log
[error]
[alert]
