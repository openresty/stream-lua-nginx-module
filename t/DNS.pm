package t::DNS;

use strict;
use warnings;

# Test::Nginx disables its UDP fixture in benchmark and leak-check modes.
our $Resolver = ($ENV{TEST_NGINX_BENCHMARK} || $ENV{TEST_NGINX_CHECK_LEAK})
    ? '$TEST_NGINX_RESOLVER' : '127.0.0.1:$TEST_NGINX_RAND_PORT_1';

sub reply {
    my ($query) = @_;
    my $localhost = "\x09localhost\0" . pack("nn", 1, 1);

    # These tests only query IPv4. Answer localhost A with 127.0.0.1.
    if (lc(substr($query, 12)) eq $localhost) {
        substr($query, 2, 6, pack("nnn", 0x8180, 1, 1));
        # The answer name points to the question at offset 12.
        return $query . pack("nnnNnC4", 0xc00c, 1, 1, 60, 4, 127, 0, 0, 1);
    }

    # Echo the transaction ID and question with an NXDOMAIN response.
    substr($query, 2, 2, pack("n", 0x8183));
    return $query;
}

1;
