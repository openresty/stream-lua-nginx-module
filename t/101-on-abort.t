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



=== TEST 11: proxy_pass receives bytes following a preread delimiter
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



=== TEST 12: a later preread handler can fill the space freed by a delimiter read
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
