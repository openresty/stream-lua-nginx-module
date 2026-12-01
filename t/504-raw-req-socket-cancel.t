# vim:set ft= ts=4 sw=4 et fdm=marker:

use Cwd qw(abs_path);
use File::Basename qw(dirname);
use Test::Nginx::Socket::Lua::Stream;

$ENV{TEST_NGINX_CERT_DIR} ||= dirname(abs_path(__FILE__));

my $nginx = $ENV{TEST_NGINX_BINARY} || 'nginx';
my $build = `$nginx -V 2>&1`;
our $NoStreamPass = $build =~ /freenginx\/|--without-stream_pass_module/;
my $preload = join ' ', grep { defined } @ENV{qw(LD_PRELOAD TEST_NGINX_LD_PRELOAD)};
our $MockIO = $preload =~ /\bmockeagain\.so\b/ && ($ENV{MOCKEAGAIN} || '') =~ /[rw]/i;

repeat_each(2);
workers(1);

plan tests => repeat_each() * (blocks() * 4 + 1);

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
            local disconnected = assert(require("ngx.semaphore").new())
            assert(ngx.on_abort(function()
                local data, err = sock:receive(1)
                assert(data == nil and err == "closed", err)
                ngx.shared.aborted:incr(port, 1, 0)
                disconnected:post()
            end))
            local reader = ngx.thread.spawn(function() return sock:receive(1) end)
            assert(ngx.thread.kill(reader))
            ngx.say("canceled")
            assert(ngx.flush(true))
            assert(disconnected:wait(30), "client did not disconnect")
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
--- log_level: info
--- timeout: 60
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
            assert(ngx.flush(true))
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
            assert(ngx.flush(true))
            local deadline = ngx.now() + 2
            while tonumber(ngx.var.bytes_received) < 4 do
                assert(ngx.now() < deadline, "preread did not buffer input")
                ngx.sleep(0.01)
            end
            ngx.say("buffer full")
            assert(ngx.flush(true))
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
            assert(ngx.flush(true))

            local deadline = ngx.now() + 2
            while not ngx.shared.handoff:get("prefix sent") do
                assert(ngx.now() < deadline, "client did not send prefix")
                ngx.sleep(0.01)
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



=== TEST 8: pass receives input sent after a canceled preread
--- stream_config
    lua_shared_dict handoff 64k;
    map $server_port $next_port {
        default 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_3 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_check_client_abort on;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local reader = ngx.thread.spawn(function() return sock:receive(1) end)
            assert(ngx.thread.kill(reader))
            ngx.say("ready")
            assert(ngx.flush(true))
            local deadline = ngx.now() + 2
            while not ngx.shared.handoff:get("sent") do
                assert(ngx.now() < deadline, "client did not send payload")
                ngx.sleep(0.01)
            end
            ngx.sleep(0)
        }
        pass $next_port;
    }

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.say(assert(assert(ngx.req.socket()):receive()))
        }
    }
--- stream_server_config
    content_by_lua_block {
        for i, port in ipairs({ $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_3 }) do
            ngx.shared.handoff:delete("sent")
            local sock = assert(ngx.socket.connect("127.0.0.1", port))
            sock:settimeout(1000)
            if i == 2 then
                assert(sock:sslhandshake(false))
            end
            assert(sock:receive() == "ready")
            assert(sock:send("payload\n"))
            assert(ngx.shared.handoff:set("sent", true))
            ngx.say(assert(sock:receive()))
            assert(sock:close())
        end
    }
--- stream_response
payload
payload
--- no_error_log
[error]
[alert]
--- skip_nginx: 4: < 1.25.5: stream pass module unavailable
--- skip_eval: 4: $::NoStreamPass



=== TEST 9: pass preserves payload sent with a routing header in one write
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_3 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_socket_buffer_size 5;
        lua_socket_max_line_size 6;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local prefix = assert(sock:peek(1))
            local headers = { l = "lr", d = "dr", e = "e1", a = "ax" }
            assert(sock:peek(2) == headers[prefix])
            local mode = assert(sock:receive(1))
            assert(mode == prefix)
            if mode == "l" then
                assert(sock:receive() == "route")
            elseif mode == "d" then
                local read = assert(sock:receiveuntil("::"))
                assert(read() == "route")
            elseif mode == "e" then
                local line, err, partial = sock:receive()
                assert(line == nil and err == "line too long" and partial == "123456")
            else
                assert(sock:receiveany(1) == "x")
            end
        }
        pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.say(assert(assert(ngx.req.socket()):receive()))
        }
    }
--- stream_server_config
    content_by_lua_block {
        local headers = { "lroute\r\n", "droute::", "ax", "e1234567" }
        for i, port in ipairs({ $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_3 }) do
            for _, header in ipairs(headers) do
                local sock = assert(ngx.socket.connect("127.0.0.1", port))
                sock:settimeout(1000)
                if i == 2 then
                    assert(sock:sslhandshake(false))
                end
                assert(sock:send(header .. "payload\n"))
                ngx.say(assert(sock:receive()))
                assert(sock:close())
            end
        end
    }
--- stream_response
payload
payload
payload
payload
payload
payload
payload
payload
--- no_error_log
[error]
[alert]
--- skip_nginx: 4: < 1.25.5: stream pass module unavailable
--- skip_eval: 4: $::NoStreamPass



=== TEST 10: pass reads a multiline header up to a split, overlapping delimiter
Bound successful reads for each routing header, allowing for short TCP and TLS reads.
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_3 ssl;
        ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
        ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";
        lua_socket_buffer_size 1028;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            local read = assert(sock:receiveuntil("ENEND\n"))
            ngx.log(ngx.NOTICE, "routing header start")
            assert(read() == string.rep("field=1\n", 128) .. "EN")
            ngx.log(ngx.NOTICE, "routing header end")
        }
        pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.say(assert(assert(ngx.req.socket()):receive()))
        }
    }
--- stream_server_config
    content_by_lua_block {
        local fields = string.rep("field=1\n", 128)
        for i, port in ipairs({ $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_3 }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", port))
            sock:settimeout(1000)
            if i == 2 then
                assert(sock:sslhandshake(false))
            end
            -- The first 1028 bytes end in ENEN. The actual delimiter
            -- starts two bytes into that prefix.
            assert(sock:send(fields .. "ENENEND\npayload\n"))
            ngx.say(assert(sock:receive()))
            assert(sock:close())
        end
    }
--- stream_response
payload
payload
--- log_level: debug
--- grep_error_log eval: qr/routing header (?:start|end)|stream lua tcp socket recv returned [1-9]\d*$/
--- grep_error_log_out eval
my $read = qr/stream lua tcp socket recv returned [1-9]\d*\n/;
# A mocked TCP read or write can split all 1032 header bytes into single bytes.
my $max_tcp_reads = $::MockIO ? 1032 : 8;
my $tcp = qr/routing header start\n(?:$read){1,$max_tcp_reads}routing header end\n/;
my $tls = qr/routing header start\n(?:$read){1,8}routing header end\n/;
qr/\A(?:$read)*$tcp(?:$read)*$tls(?:$read)*\z/
--- no_error_log
[error]
[alert]
--- skip_nginx: 5: < 1.25.5: stream pass module unavailable
--- skip_eval: 5: $::NoStreamPass



=== TEST 11: canceling a TLS peek counts the partial input handed to the proxy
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



=== TEST 12: preserve the ClientHello for an SNI-selected pass server
--- stream_config
    preread_by_lua_no_postpone on;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 default_server;
        server_name fallback.example;
        ssl_preread on;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            assert(sock:peek(1) == "r")
            local peek_bytes = ngx.var.bytes_received
            assert(sock:receive() == "route")
            ngx.say(peek_bytes, " ", ngx.var.bytes_received)
            assert(ngx.flush(true))
            return ngx.exit(ngx.DECLINED)
        }
        return fallback;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        server_name "" route.example;
        pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            local header = assert(sock:receive(5))
            local len = header:byte(4) * 256 + header:byte(5)
            ngx.print(header, assert(sock:receive(len)))
        }
    }
--- stream_server_config
    content_by_lua_block {
        -- All vectors in this TLS ClientHello fit in one length byte.
        local function vector(data)
            return string.char(0, #data) .. data
        end
        local name = "\0" .. vector("route.example")
        local sni = "\0\0" .. vector(vector(name))
        local body = "\3\3" .. string.rep("r", 32) .. "\0\0\2\0\47\1\0" .. vector(sni)
        local hello = "\22\3\1" .. vector("\1\0" .. vector(body))

        for _, split in ipairs({ false, true }) do
            local sock = assert(ngx.socket.connect("127.0.0.1", $TEST_NGINX_RAND_PORT_1))
            assert(sock:send(split and "route\n" or "route\n" .. hello))
            local counts = assert(sock:receive())
            if split then
                assert(sock:send(hello))
            end

            if counts == "0 6" then
                assert(sock:receive(#hello) == hello)
            else
                -- Consuming ssl_preread leaves the ClientHello in the core buffer.
                assert(counts == "1 6", counts)
                local reply, err = sock:receive(1)
                assert(not reply and err == "closed", err)
            end

            ngx.say("ok")
        end
    }
--- stream_response
ok
ok
--- no_error_log
[alert]
[crit]
--- skip_nginx: 4: < 1.25.5: stream pass module unavailable
--- skip_eval: 4: $::NoStreamPass



=== TEST 13: bound preread only on the listen address shared with pass
--- stream_config
    preread_by_lua_no_postpone on;
    ssl_preread on;
    lua_socket_line_read_timeout 1s;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 default_server;
        listen 0.0.0.0:$TEST_NGINX_RAND_PORT_1 default_server;
        preread_by_lua_block {
            local sock = assert(ngx.req.socket())
            assert(sock:receive() == "route")
            local bytes = ngx.var.bytes_received
            assert(sock:receive() == "payload")
            ngx.say(bytes, " ", ngx.var.bytes_received)
            ngx.flush(true)
            return ngx.exit(200)
        }
        return fallback;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        server_name pass.example;
        pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 0.0.0.0:$TEST_NGINX_RAND_PORT_1;
        server_name plain.example;
        return plain;
    }
--- stream_server_config
    ssl_preread off;
    content_by_lua_block {
        for _, host in ipairs({ "127.0.0.1", "127.0.0.2" }) do
            local sock = assert(ngx.socket.connect(host, $TEST_NGINX_RAND_PORT_1))
            assert(sock:send("route\npayload\n"))
            ngx.say(assert(sock:receive()))
            assert(sock:close())
        end
    }
--- stream_response_like eval
# Short I/O can leave any part of the second line for the next plain read.
my $plain = $::MockIO ? qr/(?:[6-9]|1[0-4])/ : 14;
qr/\A6 14\n$plain 14\n\z/
--- log_level: info
--- no_error_log
[error]
[alert]
--- skip_nginx: 4: < 1.25.5: stream pass module unavailable
--- skip_eval: 4: $::NoStreamPass



=== TEST 14: on_abort receives close_notify when ssl_preread cannot select a sibling pass server
--- stream_config
    preread_by_lua_no_postpone on;
    ssl_preread on;
    ssl_certificate "$TEST_NGINX_CERT_DIR/cert/test.crt";
    ssl_certificate_key "$TEST_NGINX_CERT_DIR/cert/test.key";

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl default_server;
        ssl_preread off;
        include ../html/abort-proxy.conf;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1 ssl;
        server_name other.example;
        pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_3 ssl default_server;
        pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_3 ssl;
        server_name route.example;
        include ../html/abort-proxy.conf;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_4 ssl default_server;
        server_name ~^[a-z]+[.]example$;
        pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_4 ssl;
        server_name *.example;
        include ../html/abort-proxy.conf;
    }
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        ssl_preread off;
        content_by_lua_block {
            local sock = assert(ngx.req.socket())
            ngx.print(assert(sock:receive("*a")))
        }
    }
--- stream_server_config
    ssl_preread off;
    content_by_lua_block {
        local ffi = require "ffi"
        ffi.cdef "int SSL_shutdown(void *ssl);"

        local ports = {
            $TEST_NGINX_RAND_PORT_1, $TEST_NGINX_RAND_PORT_3, $TEST_NGINX_RAND_PORT_4,
        }
        for _, port in ipairs(ports) do
            local sock = assert(ngx.socket.connect("127.0.0.1", port))
            assert(sock:sslhandshake(false, "route.example"))
            assert(sock:receive() == "ready")
            assert(sock:send("payload"))
            assert(ffi.C.SSL_shutdown(assert(sock:getsslpointer())) == 0)
            ngx.say(assert(sock:receive("*a")))
            assert(sock:close())
        end
    }
--- user_files
>>> abort-proxy.conf
lua_check_client_abort on;
preread_by_lua_block {
    local sock = assert(ngx.req.socket())
    local aborted = assert(require("ngx.semaphore").new())
    assert(ngx.on_abort(function() aborted:post() end))
    local reader = ngx.thread.spawn(function() return sock:receive(1) end)
    assert(ngx.thread.kill(reader))
    ngx.say("ready")
    assert(aborted:wait(1), "missing TLS abort callback")
}
proxy_half_close on;
proxy_pass 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
--- stream_response
payload
payload
payload
--- no_error_log
[error]
[alert]
--- skip_nginx: 4: < 1.25.5: stream pass module unavailable
--- skip_eval: 4: $::NoStreamPass
