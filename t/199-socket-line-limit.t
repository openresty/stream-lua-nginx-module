# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua::Stream;

repeat_each(2);

plan tests => repeat_each() * blocks() * 3;

no_long_string();
no_shuffle();
run_tests();

__DATA__

=== TEST 1: downstream default line receive rejects data above the limit
--- stream_config
    lua_socket_max_line_size 4;
--- stream_server_config
    lua_socket_buffer_size 2;
    lua_socket_log_errors off;

    content_by_lua_block {
        local sock = assert(ngx.req.socket())
        local line, err, part = sock:receive()
        ngx.say("line: ", line)
        ngx.say("error: ", err)
        ngx.say("partial: ", part)

        line, err = sock:receive()
        ngx.say("again: ", line, " ", err)
    }
--- stream_request: abcde
--- stream_response
line: nil
error: line too long
partial: abcd
again: nil closed
--- no_error_log
[error]



=== TEST 2: carriage returns count toward the upstream line limit
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        content_by_lua_block {
            ngx.print("\r\r\r\r\r")
        }
    }
--- stream_server_config
    lua_socket_buffer_size 2;
    lua_socket_max_line_size 4;

    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1",
                                               $TEST_NGINX_RAND_PORT_1))
        local line, err, part = sock:receive("*l")
        ngx.say("line: ", line)
        ngx.say("error: ", err)
        ngx.say("partial bytes: ", #part)
    }
--- stream_response
line: nil
error: line too long
partial bytes: 0
--- no_error_log
[error]



=== TEST 3: an upstream line exactly at the limit succeeds
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.say("abcd")
        }
    }
--- stream_server_config
    lua_socket_buffer_size 2;
    lua_socket_max_line_size 4;

    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1",
                                               $TEST_NGINX_RAND_PORT_2))
        local line, err = sock:receive("*l")
        ngx.say("line: ", line)
        ngx.say("error: ", err)
    }
--- stream_response
line: abcd
error: nil
--- no_error_log
[error]



=== TEST 4: partial progress does not refresh the line deadline
--- stream_config
    lua_socket_line_read_timeout 300ms;

    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        content_by_lua_block {
            local peer = assert(ngx.req.socket())
            assert(peer:receive(1) == "s")
            assert(peer:send("a"))
            ngx.sleep(0.18)
            assert(peer:send("b"))
            ngx.sleep(0.18)
            assert(peer:send("c\n"))
        }
    }
--- stream_server_config
    lua_socket_log_errors off;

    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1",
                                               $TEST_NGINX_RAND_PORT_1))
        sock:settimeout(2000)

        -- Arm the line deadline before the peer starts spacing the bytes.
        local reader = ngx.thread.spawn(function() return sock:receive() end)
        assert(sock:send("s"))
        local ok, line, err, part = ngx.thread.wait(reader)
        assert(ok, line)
        ngx.say("line: ", line)
        ngx.say("error: ", err)
        ngx.say("partial: ", part)
        assert(sock:receive(2) == "c\n")
    }
--- stream_response
line: nil
error: timeout
partial: ab
--- no_error_log
[error]



=== TEST 5: the default accepts a line longer than 64k
Allow for one-byte reads and writes under mockeagain.
--- log_level: notice
--- timeout: 30
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_1;
        content_by_lua_block {
            ngx.say(string.rep("x", 65537))
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1",
                                               $TEST_NGINX_RAND_PORT_1))
        local line = assert(sock:receive())
        ngx.say(#line)
    }
--- stream_response
65537
--- no_error_log
[error]



=== TEST 6: a server can disable inherited limits
--- stream_config
    lua_socket_max_line_size 4;
    lua_socket_line_read_timeout 50ms;
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            ngx.sleep(0.2)
            ngx.say("hello")
        }
    }
--- stream_server_config
    lua_socket_max_line_size 0;
    lua_socket_line_read_timeout 0;

    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1",
                                               $TEST_NGINX_RAND_PORT_2))
        ngx.say(assert(sock:receive("*l")))
    }
--- stream_response
hello
--- no_error_log
[error]



=== TEST 7: default line reads can outlast the socket idle timeout
--- stream_config
    server {
        listen 127.0.0.1:$TEST_NGINX_RAND_PORT_2;
        content_by_lua_block {
            for i = 1, 3 do
                ngx.print("a")
                ngx.flush(true)
                ngx.sleep(0.35)
            end
            ngx.say("b")
        }
    }
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.socket.connect("127.0.0.1",
                                               $TEST_NGINX_RAND_PORT_2))
        sock:settimeout(800)
        ngx.say(assert(sock:receive()))
    }
--- stream_response
aaab
--- no_error_log
[error]



=== TEST 8: peek on a consumed request socket after a line limit error
--- stream_server_config
    lua_socket_max_line_size 4;
    lua_socket_log_errors off;

    preread_by_lua_block {
        local sock = assert(ngx.req.socket())
        assert(sock:receive(1) == "x")
        local line, err = sock:receive()
        assert(line == nil and err == "line too long", err)

        local ok, msg = pcall(sock.peek, sock, 1)
        assert(not ok, "peek returned normally")
        ngx.ctx.peek_error = msg
    }

    content_by_lua_block {
        ngx.say(ngx.ctx.peek_error)
    }
--- stream_request chomp
xabcde
--- stream_response
attempt to peek on a consumed socket
--- no_error_log
[error]



=== TEST 9: peek after the first line read returns partial data
--- stream_server_config
    lua_socket_max_line_size 4;
    lua_socket_log_errors off;

    preread_by_lua_block {
        local sock = assert(ngx.req.socket())
        local line, err, partial = sock:receive()
        assert(line == nil and err == "line too long" and partial == "abcd", err)

        local ok, msg = pcall(sock.peek, sock, 0)
        assert(not ok, "peek returned normally")
        ngx.ctx.peek_error = msg
    }

    content_by_lua_block {
        ngx.say(ngx.ctx.peek_error)
    }
--- stream_request chomp
abcde
--- stream_response
attempt to peek on a consumed socket
--- no_error_log
[error]
