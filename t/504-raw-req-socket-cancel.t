# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua::Stream;

repeat_each(2);
workers(1);

plan tests => repeat_each() * blocks() * 4;

no_long_string();
run_tests();

__DATA__

=== TEST 1: cancel a pending raw request socket receive before later input
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;

        content_by_lua_block {
            local reader = assert(ngx.thread.spawn(function()
                local sock = assert(ngx.req.socket())
                assert(sock:receive(2))
            end))

            assert(ngx.thread.kill(reader))
            reader = nil
            collectgarbage("collect")
            collectgarbage("collect")

            ngx.say("reader canceled")
            ngx.sleep(0.1)
            ngx.say("session alive")
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.tcp())
        assert(sock:connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        assert(sock:send("a"))

        local first = assert(sock:receive())
        assert(sock:send("b"))
        local second = assert(sock:receive())

        ngx.say(first)
        ngx.say(second)
    }
--- stream_response
reader canceled
session alive
--- no_error_log
[error]
[alert]



=== TEST 2: cancel a pending raw request socket peek before later input
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local reader = assert(ngx.thread.spawn(function()
                assert(sock:peek(2))
            end))

            assert(ngx.thread.kill(reader))
            local data, err = sock:peek(1)
            assert(data == nil and err == "closed", err)
            sock = nil
            reader = nil
            collectgarbage("collect")
            collectgarbage("collect")
        }

        lua_socket_log_errors off;

        content_by_lua_block {
            ngx.say("peek canceled")
            ngx.sleep(0.1)
            ngx.say("session alive")
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.tcp())
        assert(sock:connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        assert(sock:send("a"))

        local first = assert(sock:receive())
        assert(first == "peek canceled", first)
        assert(sock:send("b"))

        ngx.say(first)
        ngx.say(assert(sock:receive()))
    }
--- stream_response
peek canceled
session alive
--- no_error_log
[error]
[alert]
