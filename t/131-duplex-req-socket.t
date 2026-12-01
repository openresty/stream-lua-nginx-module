# vim:set ft= ts=4 sw=4 et fdm=marker:

BEGIN {
    if (!defined $ENV{LD_PRELOAD}) {
        $ENV{LD_PRELOAD} = '';
    }

    if ($ENV{LD_PRELOAD} !~ /\bmockeagain\.so\b/) {
        $ENV{LD_PRELOAD} = "mockeagain.so $ENV{LD_PRELOAD}";
    }

    if ($ENV{MOCKEAGAIN} eq 'r') {
        $ENV{MOCKEAGAIN} = 'rw';

    } else {
        $ENV{MOCKEAGAIN} = 'w';
    }

    $ENV{TEST_NGINX_EVENT_TYPE} = 'poll';
    $ENV{MOCKEAGAIN_WRITE_TIMEOUT_PATTERN} = 'slow';
}

use Test::Nginx::Socket::Lua::Stream;
log_level('debug');

repeat_each(2);

plan tests => repeat_each() * (blocks() * 4);

run_tests();

__DATA__

=== TEST 1: raw downstream cosocket used in two different threads. See issue #481
--- stream_server_config
    lua_socket_read_timeout 1ms;
    lua_socket_send_timeout 1s;
    lua_socket_log_errors off;
    #lua_lingering_timeout 1ms;

    content_by_lua_block {
        local function reader(req_socket)
           -- First we receive in a blocking fashion so that ctx->downstream_co_ctx will be changed
           local data, err, partial = req_socket:receive(1)
           if err ~= "timeout" then
              ngx.log(ngx.ERR, "Did not get timeout in the receiving thread!")
              return
           end

           -- Now, sleep so that coctx->data is changed to sleep handler
           ngx.sleep(1)
        end

        local function writer(req_socket)
           -- send in a slow manner with a low timeout, so that the timeout handler will be
           local bytes, err = req_socket:send("slow!!!")
           if err ~= "timeout" then
              return error("Did not get timeout in the sending thread!")
           end
        end

        local req_socket, err = ngx.req.socket(true)
        if req_socket == nil then
           return error("Unable to get request socket:" .. (err or "nil"))
        end

        local writer_thread = ngx.thread.spawn(writer, req_socket)
        local reader_thread = ngx.thread.spawn(reader, req_socket)

        ngx.thread.wait(writer_thread)
        ngx.thread.wait(reader_thread)
        print("The two threads finished")
    }

--- no_error_log
[error]
--- error_log: The two threads finished
--- wait: 0.1
--- log_stream_response
--- stream_response_like chomp
^received \d+ bytes of response data\.$
--- timeout: 10



=== TEST 2: normal downstream cosocket used in two different threads. See issue #481
--- stream_server_config
    lua_socket_read_timeout 1ms;
    lua_socket_send_timeout 300ms;
    lua_socket_log_errors off;

    content_by_lua_block {
        local function reader(req_socket)
           -- First we receive in a blocking fashion so that ctx->downstream_co_ctx will be changed
           local data, err, partial = req_socket:receive(1)
           if err ~= "timeout" then
              ngx.log(ngx.ERR, "Did not get timeout in the receiving thread!")
              return
           end

           -- Now, sleep so that coctx->data is changed to sleep handler
           ngx.sleep(0.3)
        end

        local function writer(req_socket)
           -- send in a slow manner with a low timeout, so that the timeout handler will be
           print("sleep 0.3")
           ngx.sleep(0.1)
           print("say slow")
           ngx.say("slow!!!")
           print("flushing")
           local ok, err = ngx.flush(true)
           if not ok then
               print("flushing failed: ", err)
           end
        end

        local req_socket, err = ngx.req.socket()
        if req_socket == nil then
           return error("Unable to get request socket:" .. (err or "nil"))
        end

        local writer_thread = ngx.thread.spawn(writer, req_socket)
        local reader_thread = ngx.thread.spawn(reader, req_socket)

        ngx.thread.wait(writer_thread)
        ngx.thread.wait(reader_thread)
        print("The two threads finished")
    }

--- no_error_log
[error]
--- error_log: The two threads finished
--- wait: 0.1
--- log_stream_response
--- stream_response
received 4 bytes of response data.
--- timeout: 3



=== TEST 3: cancel reader while send is pending
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.req.socket())
        local reader = ngx.thread.spawn(function()
            assert(sock:receive(1))
        end)
        local writer = ngx.thread.spawn(function()
            return sock:send("slow!!!")
        end)

        assert(ngx.thread.kill(reader))
        local ok, bytes, err = ngx.thread.wait(writer)
        assert(ok and bytes == nil and err == "closed", err)
        print("writer received closed")
    }
--- error_log: writer received closed
--- no_error_log
[error]
--- log_stream_response
--- stream_response_like chomp
^received \d+ bytes of response data\.$



=== TEST 4: cancel writer while receive has partial data
--- stream_server_config
    preread_by_lua_block {
        local sock = assert(ngx.req.socket())
        assert(sock:peek(1) == "a")
        ngx.ctx.sock = sock
    }

    content_by_lua_block {
        local sock = ngx.ctx.sock
        local reader = ngx.thread.spawn(function()
            return sock:receive(2)
        end)
        local writer = ngx.thread.spawn(function()
            return sock:send("slow!!!")
        end)

        assert(ngx.thread.kill(writer))
        local ok, data, err, partial = ngx.thread.wait(reader)
        assert(ok and data == nil and err == "closed" and partial == "a", err)
        print("reader received closed and partial data")
    }
--- stream_request chomp
a
--- error_log: reader received closed and partial data
--- no_error_log
[error]
--- log_stream_response
--- stream_response_like chomp
^received \d+ bytes of response data\.$



=== TEST 5: cancel the surviving waiter before its close notification runs
--- stream_server_config
    content_by_lua_block {
        local sock = assert(ngx.req.socket())
        local reader = ngx.thread.spawn(function()
            sock:receive(1)
            error("canceled reader resumed")
        end)
        local writer = ngx.thread.spawn(function()
            sock:send("slow!!!")
            error("canceled writer resumed")
        end)

        assert(ngx.thread.kill(writer))
        assert(ngx.thread.kill(reader))
        ngx.sleep(0.01)
        print("both waiters canceled")
    }
--- error_log: both waiters canceled
--- no_error_log
[error]
--- log_stream_response
--- stream_response_like chomp
^received \d+ bytes of response data\.$



=== TEST 6: canceled writer returns buffered data and a partial delimiter to receiveuntil
--- stream_server_config
    lua_socket_buffer_size 1;
    preread_by_lua_block {
        local sock = assert(ngx.req.socket())
        assert(sock:peek(3) == "xab")
        ngx.ctx.sock = sock
    }

    content_by_lua_block {
        local sock = ngx.ctx.sock
        local reader = ngx.thread.spawn(function()
            local read = assert(sock:receiveuntil("abc"))
            return read()
        end)
        local writer = ngx.thread.spawn(function()
            return sock:send("slow!!!")
        end)

        assert(ngx.thread.kill(writer))
        local ok, data, err, partial = ngx.thread.wait(reader)
        assert(ok and data == nil and err == "closed" and partial == "xab", err)
        print("reader received closed and partial data")
    }
--- stream_request chomp
xab
--- error_log: reader received closed and partial data
--- no_error_log
[error]
--- log_stream_response
--- stream_response_like chomp
^received \d+ bytes of response data\.$



=== TEST 7: canceling the writer wakes a pending preread peek
--- stream_server_config
    preread_by_lua_block {
        local sock = assert(ngx.req.socket())
        local reader = ngx.thread.spawn(function() return sock:peek(2) end)
        -- The client may already have received a prefix of the canceled send.
        local writer = ngx.thread.spawn(function() return sock:send("slow") end)
        assert(ngx.thread.kill(writer))
        local ok, data, err = ngx.thread.wait(reader)
        assert(ok and data == nil and err == "closed", err)
    }
    content_by_lua_block {
        ngx.say("done")
    }
--- stream_response_like chomp
^(?:s|sl|slo)?done\n$
--- no_error_log
[error]
[alert]
