# vim:set ft= ts=4 sw=4 et fdm=marker:

use Test::Nginx::Socket::Lua::Stream;
use Cwd qw(abs_path);

our $cert = abs_path('t/cert/test.crt');
our $key = abs_path('t/cert/test.key');
our $backend = server_root() . '/origin.sock';
our $proxy = server_root() . '/dynamic.sock';
our $servers = qq{
    map \$proxy_protocol_addr \$offer { default h2; 192.0.2.2 http/1.1; 192.0.2.3 other; }
    upstream dynamic {
        server 0.0.0.1:1;
        balancer_ssl_session_cache 2;
        balancer_by_lua_block {
            assert(require("ngx.balancer").set_current_peer("unix:$backend"))
        }
    }
    server {
        listen unix:$backend ssl;
        ssl_certificate $cert;
        ssl_certificate_key $key;
        ssl_session_cache shared:ORIGIN:1m;
        ssl_protocols TLSv1.2 TLSv1.3;
        return \$ssl_session_reused;
    }
};

our $listeners = qq{
    proxy_ssl on;
    proxy_ssl_server_name on;
    proxy_ssl_name origin.test;

    server { listen unix:$proxy.a; proxy_pass dynamic; }
    server { listen unix:$proxy.b; proxy_pass dynamic; }
    server {
        listen unix:$proxy.c;
        proxy_ssl_ciphers DEFAULT;
        proxy_pass dynamic;
    }
};
our $probe = qq{content_by_lua_block {
    for _, listener in ipairs({"a", "b", "c", "a", "c"}) do
        local s = ngx.socket.tcp()
        assert(s:connect("unix:$proxy." .. listener))
        ngx.print(assert(s:receive("*a")))
        s:close()
    end
}};

repeat_each(1);
plan tests => repeat_each() * blocks() * 3;
no_long_string();
run_tests();

__DATA__

=== TEST 1: TLSv1.2 resumes matching sessions and evicts the least recently used
--- stream_config eval
$::servers . qq{
    server {
        listen unix:$::proxy proxy_protocol;
        proxy_ssl on;
        proxy_ssl_protocols TLSv1.2;
        proxy_ssl_name origin.test;
        proxy_ssl_server_name on;
        proxy_ssl_alpn \$offer;
        proxy_pass dynamic;
    }
}
--- stream_server_config eval
qq{content_by_lua_block {
    for _, i in ipairs({1, 1, 2, 1, 3, 2}) do
        local s = ngx.socket.tcp()
        assert(s:connect("unix:$::proxy"))
        assert(s:send("PROXY TCP4 192.0.2." .. i .. " 127.0.0.1 1234 443\\r\\n"))
        ngx.print(assert(s:receive("*a")))
        s:close()
    end
}}
--- stream_response chomp
.r.r..
--- no_error_log
[error]


=== TEST 2: TLSv1.3 resumes matching sessions and evicts the least recently used
--- stream_config eval
$::servers . qq{
    server {
        listen unix:$::proxy proxy_protocol;
        proxy_ssl on;
        proxy_ssl_protocols TLSv1.3;
        proxy_ssl_name origin.test;
        proxy_ssl_server_name on;
        proxy_ssl_alpn \$offer;
        proxy_pass dynamic;
    }
}
--- stream_server_config eval
qq{content_by_lua_block {
    for _, i in ipairs({1, 1, 2, 1, 3, 2}) do
        local s = ngx.socket.tcp()
        assert(s:connect("unix:$::proxy"))
        assert(s:send("PROXY TCP4 192.0.2." .. i .. " 127.0.0.1 1234 443\\r\\n"))
        ngx.print(assert(s:receive("*a")))
        s:close()
    end
}}
--- stream_response chomp
.r.r..
--- no_error_log
[error]


=== TEST 3: capacity zero disables session reuse
--- stream_config eval
(my $config = $::servers) =~ s/balancer_ssl_session_cache 2;/balancer_ssl_session_cache 0;/;
$config . qq{
    server {
        listen unix:$::proxy proxy_protocol;
        proxy_ssl on;
        proxy_ssl_protocols TLSv1.2;
        proxy_ssl_name origin.test;
        proxy_ssl_server_name on;
        proxy_ssl_alpn \$offer;
        proxy_pass dynamic;
    }
}
--- stream_server_config eval
qq{content_by_lua_block {
    for _, i in ipairs({1, 1, 2, 1, 3, 2}) do
        local s = ngx.socket.tcp()
        assert(s:connect("unix:$::proxy"))
        assert(s:send("PROXY TCP4 192.0.2." .. i .. " 127.0.0.1 1234 443\\r\\n"))
        ngx.print(assert(s:receive("*a")))
        s:close()
    end
}}
--- stream_response chomp
......
--- no_error_log
[error]


=== TEST 4: TLSv1.2 shares sessions only across servers with the same TLS context
--- stream_config eval: $::servers . "proxy_ssl_protocols TLSv1.2;" . $::listeners
--- stream_server_config eval: $::probe
--- stream_response chomp
.r.rr
--- no_error_log
[error]


=== TEST 5: TLSv1.3 shares sessions only across servers with the same TLS context
--- stream_config eval: $::servers . "proxy_ssl_protocols TLSv1.3;" . $::listeners
--- stream_server_config eval: $::probe
--- stream_response chomp
.r.rr
--- no_error_log
[error]
