#!/usr/bin/perl

use strict;
use warnings;
use IO::Socket::SSL;
use IO::Socket::INET;
use Getopt::Long;

# Ignore SIGPIPE to prevent script from dying on broken connections
$SIG{PIPE} = 'IGNORE';

# Parse command line options
my $csv = 0;
my $file = '';
GetOptions('csv' => \$csv, 'file=s' => \$file);

# Get hosts
my @hosts;
if ($file) {
    open my $fh, '<', $file or die "Cannot open file $file: $!\n";
    while (<$fh>) {
        chomp;
        push @hosts, $_ if $_;
    }
    close $fh;
} else {
    my $hostname = shift or die "Usage: $0 [--csv] [--file <file>] <hostname>\n";
    @hosts = ($hostname);
}

# Define TLS versions to test
my @versions = ('TLSv1', 'TLSv1_1', 'TLSv1_2', 'TLSv1_3');

# Array to store results for all hosts
my @host_results;

# Test each host
for my $hostname (@hosts) {
    # Hash to store results
    my %results;
    my $notes = '';

    # Check basic connectivity to port 443
    my $can_connect = 0;
    eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm(5);
        my $sock = IO::Socket::INET->new(
            PeerHost => $hostname,
            PeerPort => 443,
            Timeout => 5,
        );
        if ($sock) {
            close($sock);
            $can_connect = 1;
        }
        alarm(0);
    };
    if (!$can_connect) {
        my $err = $@ ? $@ : "connection failed";
        chomp $err;
        $notes = "Cannot connect to $hostname:443 - $err";
        for my $ver (@versions) {
            $results{$ver} = '❌';
        }
    } else {
        # Test each TLS version
        for my $ver (@versions) {
    eval {
        # Set up timeout
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm(10);  # 10 second timeout

        # Attempt SSL connection
        my $sock = IO::Socket::SSL->new(
            PeerHost => $hostname,
            PeerPort => 443,
            SSL_version => $ver,
            Timeout => 10,
            SSL_cipher_list => 'DEFAULT@SECLEVEL=0',
            SSL_reuse_ctx => 0,
        );

        if ($sock) {
            $results{$ver} = '✅';  # Check mark for success
            close($sock);
            undef $sock;
        } else {
            $results{$ver} = '❌';  # X mark for failure
        }

        alarm(0);  # Cancel alarm
    };

    # Handle errors (including timeout)
    if ($@) {
        $results{$ver} = '❌';
        my $err = $@;
        chomp $err;
        $notes .= ($notes ? '; ' : '') . "$ver: $err";
    }
        }
    }

    # Store results for this host
    push @host_results, { hostname => $hostname, results => {%results}, notes => $notes };
}

# Calculate column widths for table
my $host_width = 30;
my $notes_width = 20;
for my $hr (@host_results) {
    $host_width = length($hr->{hostname}) if length($hr->{hostname}) > $host_width;
    $notes_width = length($hr->{notes}) if length($hr->{notes}) > $notes_width;
}

# Print output based on format
if ($csv) {
    print "Hostname,TLSv1.0,TLSv1.1,TLSv1.2,TLSv1.3,Notes\n";
    for my $hr (@host_results) {
        print "$hr->{hostname},$hr->{results}{'TLSv1'},$hr->{results}{'TLSv1_1'},$hr->{results}{'TLSv1_2'},$hr->{results}{'TLSv1_3'},$hr->{notes}\n";
    }
} else {
    # Print formatted table
    printf "%-${host_width}s | %-10s | %-10s | %-10s | %-10s | %-${notes_width}s\n", "Hostname", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3", "Notes";
    print "-" x $host_width . "-+-" . "-" x 10 . "-+-" . "-" x 10 . "-+-" . "-" x 10 . "-+-" . "-" x 10 . "-+-" . "-" x $notes_width . "\n";
    for my $hr (@host_results) {
        printf "%-${host_width}s | %-11s | %-11s | %-11s | %-11s | %-${notes_width}s\n", $hr->{hostname}, $hr->{results}{'TLSv1'}, $hr->{results}{'TLSv1_1'}, $hr->{results}{'TLSv1_2'}, $hr->{results}{'TLSv1_3'}, $hr->{notes};
    }
}