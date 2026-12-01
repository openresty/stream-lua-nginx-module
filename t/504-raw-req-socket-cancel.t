# vim:set ft= ts=4 sw=4 et fdm=marker:

use Cwd qw(abs_path);
use File::Basename qw(dirname);
use Test::Nginx::Socket::Lua::Stream;

$ENV{TEST_NGINX_CERT_DIR} ||= dirname(abs_path(__FILE__));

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



=== TEST 3: disconnect after cancellation and later TCP or TLS input
--- stream_config
    lua_shared_dict aborted 64k;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        lua_socket_log_errors off;

        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            local port = ngx.var.server_port
            assert(ngx.on_abort(function()
                local data, err = sock:receive(1)
                assert(data == nil and err == "closed", err)
                ngx.shared.aborted:incr(port, 1, 0)
                ngx.exit(200)
            end))
            local reader = ngx.thread.spawn(function() return sock:receive(1) end)
            assert(ngx.thread.kill(reader))
            ngx.say("canceled")
            ngx.sleep(5)
        }
    }
--- stream_server_config
    content_by_lua_block {
        for i, port in ipairs({ $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_2 }) do
            local key = tostring(port)
            ngx.shared.aborted:delete(key)
            for n = 1, 2 do
                local sock = assert(ngx.socket.connect("127.0.0.1", port))
                if i == 2 then
                    assert(sock:sslhandshake(false))
                end
                assert(sock:receive() == "canceled")
                if n == 2 then
                    assert(sock:send(string.rep("x", 131072)))
                end
                assert(sock:close())
                local deadline = ngx.now() + 2
                while ngx.shared.aborted:get(key) ~= n do
                    assert(ngx.now() < deadline, "missing abort callback")
                    ngx.sleep(0.01)
                end
            end
            ngx.say("aborted twice")
        end
    }
--- stream_response
aborted twice
aborted twice
--- no_error_log
[error]
[alert]



=== TEST 4: proxy_pass receives TCP and TLS input beyond the full preread buffer
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_3 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        preread_buffer_size 4;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local reader = ngx.thread.spawn(function() return sock:receive(1) end)
            assert(ngx.thread.kill(reader))
            ngx.say("canceled")
            local deadline = ngx.now() + 2
            while tonumber(ngx.var.bytes_received) < 4 do
                assert(ngx.now() < deadline, "preread did not buffer input")
                ngx.sleep(0.01)
            end
        }
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.say(assert(assert(ngx.req.socket()):receive(8)))
        }
    }
--- stream_server_config
    content_by_lua_block {
        for i, port in ipairs({ $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_3 }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", port))
            sock:settimeout(1000)
            if i == 2 then
                assert(sock:sslhandshake(false))
            end

            assert(sock:receive() == "canceled")
            assert(sock:send("abcdefgh"))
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



=== TEST 5: disconnect after filling the preread buffer stops the session
--- stream_config
    lua_shared_dict sessions 64k;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        preread_buffer_size 4;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local reader = ngx.thread.spawn(function() return sock:peek(1) end)
            assert(ngx.thread.kill(reader))
            ngx.say("canceled")
            while tonumber(ngx.var.bytes_received) < 4 do
                ngx.sleep(0.01)
            end
            ngx.say("buffer full")
            ngx.sleep(5)
            error("session still running after disconnect")
        }
        log_by_lua_block {
            ngx.shared.sessions:set("finished", true)
        }
        return done;
    }
--- stream_server_config
    content_by_lua_block {
        for _, data in ipairs({ "abcd", "abcde" }) do
            ngx.shared.sessions:delete("finished")
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            assert(sock:receive() == "canceled")
            assert(sock:send(data))
            assert(sock:receive() == "buffer full")
            assert(sock:close())
            local deadline = ngx.now() + 2
            while not ngx.shared.sessions:get("finished") do
                assert(ngx.now() < deadline, "session survived disconnect")
                ngx.sleep(0.01)
            end
            ngx.say("finished")
        end
    }
--- stream_response
finished
finished
--- no_error_log
[error]
[alert]



=== TEST 6: client completes STARTTLS after the handshake waiter is canceled
--- stream_config
    lua_shared_dict handshake 64k;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            assert(ngx.on_abort(function()
                ngx.shared.handshake:set("closed", true)
                ngx.exit(200)
            end))
            local handshaker = ngx.thread.spawn(function()
                sock:serversslhandshake()
                error("canceled handshake resumed")
            end)
            assert(ngx.thread.kill(handshaker))
            ngx.shared.handshake:set("canceled", true)
            ngx.sleep(5)
        }
    }
--- stream_server_config
    content_by_lua_block {
        local state = ngx.shared.handshake
        state:delete("canceled")
        state:delete("closed")
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        local deadline = ngx.now() + 2
        while not state:get("canceled") do
            assert(ngx.now() < deadline, "handshake waiter still running")
            ngx.sleep(0.01)
        end
        assert(sock:sslhandshake(false))
        assert(sock:close())
        while not state:get("closed") do
            assert(ngx.now() < deadline, "missing abort callback")
            ngx.sleep(0.01)
        end
        ngx.say("closed")
    }
--- stream_response
closed
--- no_error_log
[error]
[alert]



=== TEST 7: ssl_preread and proxy_pass receive input sent across the preread handoff
--- stream_config
    preread_by_lua_no_postpone on;
    lua_shared_dict handoff 64k;

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        lua_check_client_abort on;
        ssl_preread on;

        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local reader = ngx.thread.spawn(function() return sock:receive(1) end)
            assert(ngx.thread.kill(reader))
            ngx.say("canceled")

            while not ngx.shared.handoff:get("prefix sent") do
                ngx.sleep(0.01)
            end

            ngx.say("next")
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
        ngx.shared.handoff:delete("prefix sent")
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        sock:settimeout(1000)
        assert(sock:receive() == "canceled")
        assert(sock:send("abc"))
        assert(ngx.shared.handoff:set("prefix sent", true))
        assert(sock:receive() == "next")
        assert(sock:send("defgh\n"))
        ngx.say(assert(sock:receive()))
    }
--- stream_response
abcdefgh
--- no_error_log
[error]
[alert]



=== TEST 8: canceling a TLS peek counts the partial input handed to the proxy
--- stream_config
    lua_shared_dict state 64k;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local reader = ngx.thread.spawn(function() return sock:peek(32) end)
            ngx.say("ready")
            -- Wake the parent before the client sends the partial record.
            local gate = assert(require("ngx.semaphore").new())
            assert(ngx.timer.at(0, function()
                gate:post()
                assert(ngx.shared.state:set("send", true))
            end))
            assert(gate:wait(2))
            assert(ngx.thread.kill(reader))
            ngx.say("canceled")
        }
        proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        log_by_lua_block {
            ngx.log(ngx.NOTICE, "router bytes received: ", ngx.var.bytes_received)
        }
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
        ngx.shared.state:delete("send")
        local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
        sock:settimeout(2000)
        assert(sock:sslhandshake(false))
        assert(sock:receive() == "ready")
        local deadline = ngx.now() + 2
        while not ngx.shared.state:get("send") do
            assert(ngx.now() < deadline)
            ngx.sleep(0.001)
        end
        assert(sock:send("abc"))
        assert(sock:receive() == "canceled")
        assert(sock:send("def\n"))
        ngx.say(assert(sock:receive()))
        assert(sock:close())
    }
--- stream_response
abcdef
--- grep_error_log eval: qr/router bytes received: \d+/
--- grep_error_log_out
router bytes received: 7
--- no_error_log
[error]
