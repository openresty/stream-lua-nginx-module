package t::StreamModules;

use strict;
use warnings;

my $nginx = $ENV{TEST_NGINX_BINARY} || 'nginx';
my $build = `$nginx -V 2>&1`;
our $NoPass = $build =~ /freenginx\/|--without-stream_pass_module/;
our $NoSslPreread = $build !~ /--with-stream_ssl_preread_module\b/;

1;
