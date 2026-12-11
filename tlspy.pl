#!/usr/bin/perl
#
# tlspy - TLS version scanner with post-quantum (PQC) readiness scoring.
#
# All protocol probing is done with hand-built TLS ClientHello records over a
# plain socket, so results do not depend on the TLS library Perl was linked
# against (macOS system Perl uses LibreSSL, which has no ML-KEM support).
# Only certificate chain retrieval uses IO::Socket::SSL / Net::SSLeay.
#
# The file is a "modulino": run it directly for the CLI, or `require` it from
# tests (t/pqc.t) to exercise the pure functions.

use strict;
use warnings;
use IO::Socket::INET;
use IO::Select;
use IO::Socket::SSL;
use Getopt::Long;
use JSON::PP;
use Time::Local qw(timegm);
use POSIX qw(ceil floor);
use Digest::SHA qw(sha256_hex);
use MIME::Base64 qw(decode_base64);

# Ignore SIGPIPE to prevent script from dying on broken connections
$SIG{PIPE} = 'IGNORE';

our $PORT = 443;                          # overridable by tests

# Chrome stops trusting ECDSA P-256 CA keys on this date.
my $P256_CA_DEADLINE = timegm(0, 0, 0, 15, 2, 2027);

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

my @VERSIONS = ('TLSv1', 'TLSv1_1', 'TLSv1_2', 'TLSv1_3');
my %VERSION_WIRE  = (TLSv1 => 0x0301, TLSv1_1 => 0x0302, TLSv1_2 => 0x0303, TLSv1_3 => 0x0304);
my %VERSION_LABEL = (0x0300 => 'SSLv3', 0x0301 => 'TLSv1.0', 0x0302 => 'TLSv1.1',
                     0x0303 => 'TLSv1.2', 0x0304 => 'TLSv1.3');

use constant {
    G_SECP256R1 => 0x0017, G_SECP384R1 => 0x0018, G_SECP521R1 => 0x0019,
    G_X25519 => 0x001d, G_X448 => 0x001e,
    G_MLKEM512 => 0x0200, G_MLKEM768 => 0x0201, G_MLKEM1024 => 0x0202,
    G_SECP256R1_MLKEM768 => 0x11eb, G_X25519_MLKEM768 => 0x11ec,
    G_SECP384R1_MLKEM1024 => 0x11ed,
    G_X25519_KYBER_DRAFT => 0x6399,
};

my %GROUP_NAME = (
    G_SECP256R1, 'secp256r1', G_SECP384R1, 'secp384r1', G_SECP521R1, 'secp521r1',
    G_X25519, 'X25519', G_X448, 'X448',
    G_MLKEM512, 'MLKEM512', G_MLKEM768, 'MLKEM768', G_MLKEM1024, 'MLKEM1024',
    G_SECP256R1_MLKEM768, 'SecP256r1MLKEM768', G_X25519_MLKEM768, 'X25519MLKEM768',
    G_SECP384R1_MLKEM1024, 'SecP384r1MLKEM1024',
    G_X25519_KYBER_DRAFT, 'X25519Kyber768Draft00',
);
# Standardized NIST ML-KEM hybrids and pure ML-KEM: full key-exchange points.
my %NIST_PQ_GROUP = map { $_ => 1 } (G_MLKEM512, G_MLKEM768, G_MLKEM1024,
    G_SECP256R1_MLKEM768, G_X25519_MLKEM768, G_SECP384R1_MLKEM1024);

my %CIPHER_NAME = (
    0x1301 => 'TLS_AES_128_GCM_SHA256',
    0x1302 => 'TLS_AES_256_GCM_SHA384',
    0x1303 => 'TLS_CHACHA20_POLY1305_SHA256',
    0xc02b => 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
    0xc02c => 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
    0xc02f => 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
    0xc030 => 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
    0xcca8 => 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
    0xcca9 => 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
    0xc009 => 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA',
    0xc00a => 'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA',
    0xc013 => 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA',
    0xc014 => 'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
    0xc023 => 'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256',
    0xc027 => 'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256',
    0x009e => 'TLS_DHE_RSA_WITH_AES_128_GCM_SHA256',
    0x009f => 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384',
    0x0033 => 'TLS_DHE_RSA_WITH_AES_128_CBC_SHA',
    0x0039 => 'TLS_DHE_RSA_WITH_AES_256_CBC_SHA',
    0x009c => 'TLS_RSA_WITH_AES_128_GCM_SHA256',
    0x009d => 'TLS_RSA_WITH_AES_256_GCM_SHA384',
    0x003c => 'TLS_RSA_WITH_AES_128_CBC_SHA256',
    0x003d => 'TLS_RSA_WITH_AES_256_CBC_SHA256',
    0x002f => 'TLS_RSA_WITH_AES_128_CBC_SHA',
    0x0035 => 'TLS_RSA_WITH_AES_256_CBC_SHA',
    0x000a => 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
);
my @TLS13_SUITES  = (0x1302, 0x1301, 0x1303);
my @ECDHE_SUITES  = (0xc02c, 0xc02b, 0xc030, 0xc02f, 0xcca9, 0xcca8, 0xc023, 0xc027,
                     0xc00a, 0xc009, 0xc014, 0xc013);
my @STATIC_RSA    = (0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f, 0x000a);
# Broad list for TLS 1.0/1.1/1.2 version probes: anything a legacy server might pick.
my @LEGACY_SUITES = (@ECDHE_SUITES, 0x009f, 0x009e, 0x0039, 0x0033, @STATIC_RSA);

my $HRR_RANDOM = pack('H*', 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c');

# --------------------------------------------------------------------------
# ClientHello construction
# --------------------------------------------------------------------------

sub rnd { return join '', map { chr int rand 256 } 1 .. $_[0] }

sub tls_ext { my ($type, $data) = @_; return pack('nn', $type, length $data) . $data }

# A structurally valid 1184-byte ML-KEM-768 / Kyber-768 encapsulation key:
# 3 polynomials x 256 random 12-bit coefficients (< q=3329) packed two per
# three bytes, then a 32-byte rho. We never complete the handshake, so no
# real keypair is needed - the server's modulus check only needs valid
# coefficients.
sub mlkem768_like_key {
    my $ek = '';
    for (1 .. 3 * 128) {
        my ($a, $b) = (int rand 3329, int rand 3329);
        $ek .= pack('C3', $a & 0xff, (($a >> 8) & 0x0f) | (($b & 0x0f) << 4), $b >> 4);
    }
    return $ek . rnd(32);
}

sub key_share_data {
    my ($group) = @_;
    return mlkem768_like_key() . rnd(32) if $group == G_X25519_MLKEM768;      # ML-KEM || X25519
    return rnd(32) . mlkem768_like_key() if $group == G_X25519_KYBER_DRAFT;   # X25519 || Kyber
    return rnd(32)                       if $group == G_X25519;
    die "no key share generator for group $group\n";
}

# Options: host, version (legacy probes), tls13 (bool), ciphers, groups,
# shares (group ids to send key shares for), versions (supported_versions).
sub build_client_hello {
    my (%o) = @_;
    my @groups  = @{ $o{groups} };
    my @ciphers = @{ $o{ciphers} };
    my $legacy  = $o{tls13} ? 0x0303 : $o{version};
    my @ext;

    my $name = $o{host};
    if ($name !~ /^\d{1,3}(?:\.\d{1,3}){3}$/ && $name !~ /:/) {
        my $entry = pack('Cn', 0, length $name) . $name;
        push @ext, tls_ext(0, pack('n', length $entry) . $entry);
    }
    push @ext, tls_ext(10, pack('n n*', 2 * @groups, @groups));
    push @ext, tls_ext(11, "\x01\x00");
    if ($o{tls13} || $legacy >= 0x0303) {
        my @sig = (0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201);
        push @ext, tls_ext(13, pack('n n*', 2 * @sig, @sig));
    }
    if ($o{tls13}) {
        my @v = @{ $o{versions} || [0x0304] };
        push @ext, tls_ext(43, pack('C n*', 2 * @v, @v));
        push @ext, tls_ext(45, "\x01\x01");
        my $shares = join '', map { my $d = key_share_data($_); pack('nn', $_, length $d) . $d } @{ $o{shares} };
        push @ext, tls_ext(51, pack('n', length $shares) . $shares);
    }
    my $exts = join '', @ext;
    my $sid  = $o{tls13} ? rnd(32) : '';
    my $body = pack('n', $legacy) . rnd(32) . pack('C', length $sid) . $sid
             . pack('n n*', 2 * @ciphers, @ciphers) . "\x01\x00"
             . pack('n', length $exts) . $exts;
    my $hs = "\x01" . substr(pack('N', length $body), 1) . $body;
    return "\x16\x03\x01" . pack('n', length $hs) . $hs;
}

# --------------------------------------------------------------------------
# ServerHello parsing and network exchange
# --------------------------------------------------------------------------

# Parse the start of a server record stream. Returns a hashref whose `kind` is
# one of: incomplete, alert, serverhello, other.
sub parse_server_response {
    my ($buf) = @_;
    return { kind => 'incomplete' } if length $buf < 5;
    my ($type, undef, $rlen) = unpack('Cnn', $buf);
    if ($type == 21) {
        return { kind => 'incomplete' } if length $buf < 7;
        my ($level, $desc) = unpack('CC', substr($buf, 5, 2));
        return { kind => 'alert', level => $level, desc => $desc };
    }
    return { kind => 'other', type => $type } unless $type == 22;

    # Reassemble handshake bytes across consecutive handshake records.
    my ($hs, $off) = ('', 0);
    while ($off + 5 <= length $buf) {
        my ($t, undef, $l) = unpack('Cnn', substr($buf, $off, 5));
        last unless $t == 22 && $off + 5 + $l <= length $buf;
        $hs  .= substr($buf, $off + 5, $l);
        $off += 5 + $l;
        last if length $hs >= 4 && length $hs >= 4 + unpack('N', "\0" . substr($hs, 1, 3));
    }
    return { kind => 'incomplete' } if length $hs < 4;
    my $hlen = unpack('N', "\0" . substr($hs, 1, 3));
    return { kind => 'incomplete' } if length $hs < 4 + $hlen;
    return { kind => 'other', type => 22, hs_type => ord $hs } unless ord($hs) == 2;

    my $b      = substr($hs, 4, $hlen);
    my $legacy = unpack('n', $b);
    my $random = substr($b, 2, 32);
    my $p      = 35 + ord(substr($b, 34, 1));
    my $cipher = unpack('n', substr($b, $p, 2));
    $p += 3;                                   # cipher suite + compression method
    my %r = (kind => 'serverhello', legacy => $legacy, version => $legacy,
             cipher => $cipher, hrr => ($random eq $HRR_RANDOM ? 1 : 0));
    if ($p + 2 <= length $b) {
        my $end = $p + 2 + unpack('n', substr($b, $p, 2));
        $p += 2;
        while ($p + 4 <= $end) {
            my ($et, $el) = unpack('nn', substr($b, $p, 4));
            my $ed = substr($b, $p + 4, $el);
            $p += 4 + $el;
            $r{version} = unpack('n', $ed) if $et == 43 && $el == 2;
            if ($et == 51 && $el >= 2) {
                $r{group}   = unpack('n', $ed);
                $r{keylen}  = $el - 4 if $el > 2;
            }
        }
    }
    return \%r;
}

# Send one ClientHello and return the parsed first server response.
sub exchange {
    my ($host, $port, $hello, $timeout) = @_;
    $timeout ||= 5;
    my $sock = IO::Socket::INET->new(PeerHost => $host, PeerPort => $port, Timeout => $timeout)
        or return { kind => 'noconnect' };
    $sock->autoflush(1);
    my $sel = IO::Select->new($sock);
    my ($buf, $deadline) = ('', time + $timeout);
    my $result = eval {
        syswrite($sock, $hello) // return { kind => 'closed' };
        while (1) {
            my $left = $deadline - time;
            return { kind => 'timeout' } if $left <= 0;
            next unless $sel->can_read($left);
            my $n = sysread($sock, $buf, 4096, length $buf);
            if (!$n) {
                my $r = parse_server_response($buf);
                return $r->{kind} eq 'incomplete' ? { kind => 'closed' } : $r;
            }
            my $r = parse_server_response($buf);
            return $r unless $r->{kind} eq 'incomplete';
        }
    };
    close $sock;
    return $result // { kind => 'error', error => $@ };
}

# --------------------------------------------------------------------------
# Probes
# --------------------------------------------------------------------------

# Does the server accept the given protocol version? Returns (bool, response).
# Every probe connects to $host and sends $sni (default: $host) as the server name.
sub probe_version {
    my ($host, $ver, $sni) = @_;
    $sni //= $host;
    my $r;
    if ($ver eq 'TLSv1_3') {
        $r = exchange($host, $PORT, build_client_hello(
            host => $sni, tls13 => 1, ciphers => [@TLS13_SUITES],
            groups => [G_X25519, G_SECP256R1, G_SECP384R1], shares => [G_X25519],
            versions => [0x0304]));
        return ((($r->{kind} eq 'serverhello' && $r->{version} == 0x0304) ? 1 : 0), $r);
    }
    $r = exchange($host, $PORT, build_client_hello(
        host => $sni, version => $VERSION_WIRE{$ver}, ciphers => [@LEGACY_SUITES],
        groups => [G_X25519, G_SECP256R1, G_SECP384R1, G_SECP521R1]));
    return ((($r->{kind} eq 'serverhello' && $r->{version} == $VERSION_WIRE{$ver}) ? 1 : 0), $r);
}

# TLS 1.3 handshake offering a real X25519MLKEM768 share (plus X25519 fallback).
# Returns { tls_version, cipher, group, hrr, pq_hello_failed, error }.
sub probe_pq {
    my ($host, $sni) = @_;
    $sni //= $host;
    my @groups = (G_X25519_MLKEM768, G_SECP256R1_MLKEM768, G_SECP384R1_MLKEM1024, G_X25519,
                  G_SECP256R1, G_SECP384R1, G_SECP521R1, G_MLKEM512, G_MLKEM768, G_MLKEM1024,
                  G_X25519_KYBER_DRAFT);
    my $hello = sub {
        my (%o) = @_;
        return build_client_hello(host => $sni, tls13 => 1, versions => [0x0304, 0x0303],
            ciphers => [@TLS13_SUITES, @ECDHE_SUITES], groups => \@groups, %o);
    };
    my %out;
    my $r = exchange($host, $PORT, $hello->(shares => [G_X25519_MLKEM768, G_X25519]));
    if ($r->{kind} ne 'serverhello') {
        # Some middleboxes choke on the large (PQ) ClientHello; retry classical.
        $out{pq_hello_failed} = 1;
        $r = exchange($host, $PORT, $hello->(shares => [G_X25519]));
    }
    return { %out, error => ($r->{kind} eq 'alert' ? sprintf('alert %d', $r->{desc}) : $r->{kind}) }
        if $r->{kind} ne 'serverhello';

    %out = (%out, tls_version => $VERSION_LABEL{$r->{version}} // sprintf('0x%04x', $r->{version}),
            cipher => $r->{cipher}, group => $r->{group}, hrr => $r->{hrr});

    # Not PQ yet? See whether the legacy Kyber draft is accepted.
    if (defined $out{group} && !$NIST_PQ_GROUP{ $out{group} }) {
        my $k = exchange($host, $PORT, build_client_hello(host => $sni, tls13 => 1,
            versions => [0x0304], ciphers => [@TLS13_SUITES],
            groups => [G_X25519_KYBER_DRAFT, G_X25519], shares => [G_X25519_KYBER_DRAFT]));
        $out{group} = G_X25519_KYBER_DRAFT
            if $k->{kind} eq 'serverhello' && defined $k->{group} && $k->{group} == G_X25519_KYBER_DRAFT;
    }
    return \%out;
}

# Does the server accept static-RSA (non-forward-secret) key exchange?
sub probe_rsa_kex {
    my ($host, $sni) = @_;
    $sni //= $host;
    my $r = exchange($host, $PORT, build_client_hello(host => $sni, version => 0x0303,
        ciphers => [@STATIC_RSA], groups => [G_X25519, G_SECP256R1, G_SECP384R1]));
    return ($r->{kind} eq 'serverhello' && $r->{version} == 0x0303) ? 1 : 0;
}

# --------------------------------------------------------------------------
# X.509 inspection (minimal DER walker; exact OIDs, no OpenSSL dependency)
# --------------------------------------------------------------------------

sub der_read {
    my ($s, $off) = @_;
    die "truncated DER\n" if $off + 2 > length $s;
    my $tag = ord substr($s, $off, 1);
    my $len = ord substr($s, $off + 1, 1);
    my $hl  = 2;
    if ($len & 0x80) {
        my $n = $len & 0x7f;
        $len = 0;
        $len = ($len << 8) | ord(substr($s, $off + 2 + $_, 1)) for 0 .. $n - 1;
        $hl = 2 + $n;
    }
    die "truncated DER\n" if $off + $hl + $len > length $s;
    return ($tag, substr($s, $off + $hl, $len), $off + $hl + $len);
}

# Children of a constructed element as [tag, content, raw-bytes] triples.
sub der_kids {
    my ($c) = @_;
    my ($o, @k) = (0);
    while ($o < length $c) {
        my ($t, $v, $n) = der_read($c, $o);
        push @k, [$t, $v, substr($c, $o, $n - $o)];
        $o = $n;
    }
    return @k;
}

sub oid_decode {
    my @b = unpack('C*', $_[0]);
    my $f = shift @b;
    my @o = (int($f / 40), $f % 40);
    my $v = 0;
    for (@b) { $v = ($v << 7) | ($_ & 0x7f); unless ($_ & 0x80) { push @o, $v; $v = 0 } }
    return join '.', @o;
}

my %SIG_NAME = (
    '1.2.840.10045.4.1' => ['ECDSA with SHA-1', 1],  '1.2.840.10045.4.3.2' => ['ECDSA with SHA-256', 0],
    '1.2.840.10045.4.3.3' => ['ECDSA with SHA-384', 0], '1.2.840.10045.4.3.4' => ['ECDSA with SHA-512', 0],
    '1.2.840.113549.1.1.2' => ['RSA with MD2', 1],   '1.2.840.113549.1.1.4' => ['RSA with MD5', 1],
    '1.2.840.113549.1.1.5' => ['RSA with SHA-1', 1], '1.2.840.113549.1.1.11' => ['RSA with SHA-256', 0],
    '1.2.840.113549.1.1.12' => ['RSA with SHA-384', 0], '1.2.840.113549.1.1.13' => ['RSA with SHA-512', 0],
    '1.2.840.113549.1.1.10' => ['RSASSA-PSS', 0],
    '1.3.101.112' => ['Ed25519', 0], '1.3.101.113' => ['Ed448', 0],
);
my %CURVE = ('1.2.840.10045.3.1.7' => ['P-256', 256], '1.3.132.0.34' => ['P-384', 384],
             '1.3.132.0.35' => ['P-521', 521]);
my @MLDSA = (undef) x 17; @MLDSA[17 .. 19] = ('ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87');

sub pq_sig_oid_name {   # NIST FIPS 204 / 205 OIDs: 2.16.840.1.101.3.4.3.17-31
    my ($oid) = @_;
    return unless $oid =~ /^2\.16\.840\.1\.101\.3\.4\.3\.(\d+)$/ && $1 >= 17 && $1 <= 31;
    return $MLDSA[$1] // 'SLH-DSA';
}

sub der_time {
    my ($tag, $v) = @_;
    my @d = $tag == 0x17 ? $v =~ /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/
                         : $v =~ /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/;
    die "bad time\n" unless @d == 6;
    $d[0] += $d[0] >= 50 ? 1900 : 2000 if $tag == 0x17;
    return timegm($d[5], $d[4], $d[3], $d[2], $d[1] - 1, $d[0]);
}

my %ATTR = ('2.5.4.3' => 'CN', '2.5.4.10' => 'O');
sub der_name {
    my ($raw_content) = @_;
    my %n;
    for my $rdn (der_kids($raw_content)) {
        for my $atv (der_kids($rdn->[1])) {
            my ($oid, $val) = der_kids($atv->[1]);
            my $k = $ATTR{ oid_decode($oid->[1]) } or next;
            my $s = $val->[1];
            utf8::decode($s) if $val->[0] == 0x0c;
            $s =~ s/[[:cntrl:]]/?/g;             # remote-controlled text: no terminal escapes
            $n{$k} //= $s;
        }
    }
    return \%n;
}

sub rsa_modulus_bits {
    my ($spki_bits) = @_;                         # BIT STRING content incl. unused-bits byte
    my ($seq) = der_kids(substr($spki_bits, 1));
    my ($mod) = der_kids($seq->[1]);
    my $m = $mod->[1];
    $m =~ s/^\0+//;
    return 0 unless length $m;
    return (length($m) - 1) * 8 + length(sprintf('%b', ord substr($m, 0, 1)));
}

sub parse_cert {
    my ($der) = @_;
    my (undef, $cert) = der_read($der, 0);
    my ($tbs, $outer_sig) = der_kids($cert);
    my @t = der_kids($tbs->[1]);
    my $o = $t[0][0] == 0xA0 ? 1 : 0;
    my ($sigalg, $issuer, $validity, $subject, $spki) = @t[$o + 1 .. $o + 5];

    my %c = (der => $der);
    $c{sig_oid} = oid_decode((der_kids($sigalg->[1]))[0][1]);
    my $pq_sig = pq_sig_oid_name($c{sig_oid});
    my ($sn, $weak) = $pq_sig ? ($pq_sig, 0) : @{ $SIG_NAME{ $c{sig_oid} } // [$c{sig_oid}, 0] };
    @c{qw(sig_name sig_weak sig_pq)} = ($sn, $weak, $pq_sig ? 1 : 0);

    my @v = der_kids($validity->[1]);
    $c{not_before} = der_time(@{ $v[0] }[0, 1]);
    $c{not_after}  = der_time(@{ $v[1] }[0, 1]);

    my ($sub, $iss) = (der_name($subject->[1]), der_name($issuer->[1]));
    $c{subject_cn} = $sub->{CN}; $c{subject_o} = $sub->{O};
    $c{issuer_cn}  = $iss->{CN}; $c{issuer_o}  = $iss->{O};
    $c{self_signed} = $subject->[2] eq $issuer->[2] ? 1 : 0;

    my ($algid, $bits) = der_kids($spki->[1]);
    my @a   = der_kids($algid->[1]);
    my $oid = oid_decode($a[0][1]);
    @c{qw(key_type key_label key_bits key_pq key_weak curve)} = ('Unknown', "Unknown ($oid)", 0, 0, 0, undef);
    if ($oid eq '1.2.840.10045.2.1') {
        my $cv = $a[1] && $a[1][0] == 6 ? $CURVE{ oid_decode($a[1][1]) } : undef;
        @c{qw(key_type curve key_bits)} = ('ECDSA', $cv ? ($cv->[0], $cv->[1]) : ('unknown', 0));
        $c{key_label} = "ECDSA $c{curve}";
    } elsif ($oid eq '1.2.840.113549.1.1.1') {
        my $n = rsa_modulus_bits($bits->[1]);
        @c{qw(key_type key_bits key_label)} = ('RSA', $n, "RSA-$n");
        $c{key_weak} = $n < 2048 ? 1 : 0;
    } elsif ($oid eq '1.3.101.112' || $oid eq '1.3.101.113') {
        my $n = $oid eq '1.3.101.112' ? 'Ed25519' : 'Ed448';
        @c{qw(key_type key_label key_bits)} = ($n, $n, $oid eq '1.3.101.112' ? 256 : 448);
    } elsif (my $pq = pq_sig_oid_name($oid)) {
        @c{qw(key_type key_label key_pq)} = ($pq =~ /^ML/ ? 'ML-DSA' : 'SLH-DSA', $pq, 1);
    }
    $c{fingerprint} = join ':', uc(sha256_hex($der)) =~ /(..)/g;
    return \%c;
}

# Net::SSLeay has no i2d_X509 on all builds; round-trip through PEM.
sub x509_der {
    my ($pem) = Net::SSLeay::PEM_get_string_X509($_[0]);
    $pem =~ s/-----[^-]+-----|\s+//g;
    return decode_base64($pem);
}

# Fetch the certificate chain as DER blobs (leaf first). Prefers the chain the
# local trust store built (includes the root); falls back to the served chain.
# Returns { certs => [der...], verified => 1|0|undef, trust_error => str }.
sub fetch_chain {
    my ($host, $sni) = @_;
    $sni //= $host;
    my (%built, $err);
    my $cb = sub {
        my ($ok, $store, undef, undef, $cert, $depth) = @_;
        if (!$ok && !$err) {
            my $code = Net::SSLeay::X509_STORE_CTX_get_error($store);
            $err = $code ? Net::SSLeay::X509_verify_cert_error_string($code) : "verification failed";
        }
        $built{$depth} = x509_der($cert) if $cert;
        return 1;                                # never abort: we want the chain regardless
    };
    my %args = (PeerHost => $host, PeerPort => $PORT, SSL_hostname => $sni, Timeout => 10);
    my $verify = 1;
    # Never let IO::Socket::SSL check the name: on a mismatch it aborts the connection, we fall back to an
    # unverified one and lose the CA trust result. Names are checked below, only when an SNI override is in use.
    $args{SSL_verifycn_scheme} = 'none';
    my $sock = eval { IO::Socket::SSL->new(%args, SSL_verify_mode => SSL_VERIFY_PEER, SSL_verify_callback => $cb) };
    if (!$sock) {                                # e.g. no CA bundle available
        $verify = 0;
        $sock = eval { IO::Socket::SSL->new(%args, SSL_verify_mode => SSL_VERIFY_NONE) }
            or return { certs => [], error => 'TLS connect failed: ' . ($SSL_ERROR || $@ || 'unknown') };
    }
    my @x509   = Net::SSLeay::get_peer_cert_chain($sock->_get_ssl_object);
    my @served = map { x509_der($_) } @x509;
    # With an SNI override, also check the leaf is valid for that name (otherwise names are not checked).
    my $name_ok = ($sni ne $host && @x509) ? (IO::Socket::SSL::verify_hostname_of_cert($sni, $x509[0], 'www') ? 1 : 0) : undef;
    close $sock;
    my @certs = (!$err && $verify && %built) ? map { $built{$_} } sort { $a <=> $b } keys %built : @served;
    return { certs => \@certs, verified => ($verify ? ($err ? 0 : 1) : undef), trust_error => $err,
             name => $sni, name_ok => $name_ok };
}

# Parse DER blobs into annotated chain entries (role: leaf/intermediate/root).
sub build_chain {
    my (@ders) = @_;
    my @chain;
    for my $i (0 .. $#ders) {
        my $c = parse_cert($ders[$i]);
        $c->{role} = $i == 0 ? ($c->{self_signed} && @ders == 1 ? 'root' : 'leaf')
                             : ($c->{self_signed} ? 'root' : 'intermediate');
        push @chain, $c;
    }
    return \@chain;
}

# --------------------------------------------------------------------------
# Scoring: traffic (60) + certificates (40) = 0-100
# --------------------------------------------------------------------------

sub group_label {
    my ($g) = @_;
    return undef unless defined $g;
    return sprintf('%s (0x%04x)', $GROUP_NAME{$g} // 'unknown group', $g);
}

sub cipher_name { return $CIPHER_NAME{ $_[0] } // sprintf('0x%04X', $_[0]) }

sub cipher_label {                               # (label, bits)
    my ($n) = @_;
    return ("AES-$1-GCM ($1-bit)", $1)  if $n =~ /AES_(\d+)_GCM/;
    return ("AES-$1-CBC ($1-bit)", $1)  if $n =~ /AES_(\d+)_CBC/;
    return ('ChaCha20-Poly1305 (256-bit)', 256) if $n =~ /CHACHA20/;
    return ('3DES (112-bit)', 112)      if $n =~ /3DES/;
    return ($n, 0);
}

sub min_version_label {
    my ($v) = @_;
    for my $k (@VERSIONS) { return $VERSION_LABEL{ $VERSION_WIRE{$k} } if $v->{$k} }
    return undef;
}

sub grade_for {
    my ($s) = @_;
    return $s >= 97 ? 'A+' : $s >= 88 ? 'A' : $s >= 82 ? 'A-' : $s >= 75 ? 'B+'
         : $s >= 65 ? 'B'  : $s >= 50 ? 'C' : $s >= 35 ? 'D' : 'F';
}

sub score_traffic {
    my ($pr) = @_;
    my $g   = $pr->{group};
    my $kex = !defined $g ? 0 : $NIST_PQ_GROUP{$g} ? 45 : $g == G_X25519_KYBER_DRAFT ? 30
            : ($g == G_SECP384R1 || $g == G_SECP521R1) ? 18 : 0;
    my $v     = $pr->{versions};
    my $minv  = min_version_label($v) // '';
    my $legacy_on = ($v->{TLSv1} || $v->{TLSv1_1}) ? 1 : 0;
    my $tls   = $pr->{tls_version} // '';
    my $proto = $tls eq 'TLSv1.3' ? ($legacy_on ? 5 : 15)
              : ($tls eq 'TLSv1.2' && $pr->{fs} && !$legacy_on) ? 8 : 0;

    my ($clabel, $cbits) = defined $pr->{cipher} ? cipher_label(cipher_name($pr->{cipher})) : ('unknown', 0);
    my @checks = (
        { label => 'Key exchange', mono => 1, status => $kex == 45 ? 'pass' : $kex > 0 ? 'warn' : 'fail',
          value => group_label($g) // ($tls eq 'TLSv1.2' ? 'classical ECDHE (TLS 1.2)' : 'unknown') },
        { label => 'Protocol', mono => 1, value => $tls || 'unknown',
          status => $tls eq 'TLSv1.3' ? 'pass' : $tls eq 'TLSv1.2' ? 'warn' : 'fail' },
        { label => 'Min TLS version', mono => 1, value => $minv || 'unknown',
          status => $legacy_on ? 'fail' : 'pass' },
        { label => 'Symmetric cipher', mono => 1, value => $clabel,
          status => $cbits >= 256 ? 'pass' : $cbits > 0 ? 'warn' : 'info' },
        { label => 'Forward secrecy', value => $pr->{fs} ? 'Enabled' : 'Disabled',
          status => $pr->{fs} ? 'pass' : 'fail' },
    );
    push @checks, { label => 'TLS 1.2 RSA key exchange', status => $pr->{rsa_kex} ? 'fail' : 'pass',
                    value => $pr->{rsa_kex} ? 'Accepted' : 'Disabled' } if defined $pr->{rsa_kex};

    my $status = $kex >= 30 ? 'post-quantum' : 'classical';
    return {
        score => $kex + $proto, maxScore => 60, status => $status,
        label => $status eq 'post-quantum' ? 'Post-quantum active' : 'Classical only',
        headline => defined $g ? ($GROUP_NAME{$g} // 'unknown group') . ($kex >= 30 ? ' hybrid key exchange' : ' key exchange')
                               : 'No TLS 1.3 key exchange group',
        summary => $kex == 45 ? 'Clients offering a NIST ML-KEM hybrid group get post-quantum key exchange here, which protects recorded traffic from known future decryption. Older clients still use classical key exchange.'
                 : $kex == 30 ? 'Only the legacy Kyber draft group was accepted. Move to the standardized X25519MLKEM768.'
                 : 'Key exchange is classical: recorded traffic can be decrypted later by a future quantum computer (harvest-now-decrypt-later).',
        checks => \@checks,
    }, $kex;
}

sub score_certs {
    my ($cs, $now) = @_;                         # $cs: { chain, verified, trust_error }
    my $chain = $cs->{chain} || [];
    my ($leaf) = grep { $_->{role} eq 'leaf' } @$chain;
    unless ($leaf) {
        return { score => 0, maxScore => 40, status => 'unknown', label => 'No certificate',
                 headline => 'No certificate chain retrieved', summary => $cs->{error} || 'Could not read the certificate chain.',
                 checks => [] }, { p256ca => 0 };
    }
    my @nonroot = grep { $_->{role} ne 'root' } @$chain;
    my $p256ca  = scalar grep { $_->{role} ne 'leaf' && $_->{key_type} eq 'ECDSA' && ($_->{curve} // '') eq 'P-256' } @$chain;
    my $expired = scalar grep { $_->{not_after} < $now || $_->{not_before} > $now } @nonroot;
    my $weak    = scalar grep { $_->{key_weak} || $_->{sig_weak} } @nonroot;
    my $untrusted = defined $cs->{verified} && !$cs->{verified};
    my $mismatch = defined $cs->{name_ok} && !$cs->{name_ok};   # only checked with an SNI override
    my $bad     = $expired || $weak || $untrusted || $mismatch;

    my $key_pts = sub {
        my ($c) = @_;
        return 28 if $c->{key_pq};
        return 24 if $c->{key_type} eq 'ECDSA' && $c->{key_bits} >= 384;
        return 24 if $c->{key_type} eq 'RSA' && $c->{key_bits} >= 3072;
        return 18 if $c->{key_type} eq 'RSA' && $c->{key_bits} >= 2048;
        return 2;                                # P-256 leaf, Ed25519/Ed448, other
    };
    my ($alg) = sort { $a <=> $b } map { $key_pts->($_) } @nonroot;
    my $days   = ceil(($leaf->{not_after} - $leaf->{not_before}) / 86400);
    my $remain = floor(($leaf->{not_after} - $now) / 86400);
    my $life   = $days <= 100 ? 12 : $days <= 200 ? 8 : $days <= 400 ? 4 : 0;
    ($alg, $life) = (0, 0) if $p256ca || $bad;

    my $pq_chain = !grep { !$_->{key_pq} } @nonroot;
    my $lp = $key_pts->($leaf);
    my @checks = (
        { label => 'Leaf public key', value => $leaf->{key_label}, mono => 1,
          status => $leaf->{key_weak} ? 'fail' : $lp >= 24 ? 'pass' : 'warn' },
        { label => 'Leaf signature', value => $leaf->{sig_name}, mono => 1,
          status => $leaf->{sig_weak} ? 'fail' : 'info' },
        { label => 'Validity (rotation proxy)', value => "$days days (${remain}d remaining)",
          status => ($remain < 0 || $days > 200) ? 'warn' : 'pass' },
        { label => 'Chain trust', status => $untrusted ? 'fail' : defined $cs->{verified} ? 'pass' : 'info',
          value => $untrusted ? "Untrusted: $cs->{trust_error}"
                 : defined $cs->{verified} ? sprintf('Valid (%d certificates)', scalar @$chain)
                 : 'Not verified (no local CA bundle)' },
    );
    push @checks, { label => 'Hostname match', status => $mismatch ? 'fail' : 'pass',
                    value => $mismatch ? "Certificate is not valid for $cs->{name}" : "Valid for $cs->{name}" }
        if defined $cs->{name_ok};
    push @checks, { label => 'ECDSA P-256 CA in chain', value => 'Chrome distrusts P-256 CAs on 2027-03-15', status => 'fail' } if $p256ca;
    push @checks, { label => 'Chain problems', value => join(', ', ($expired ? 'expired' : ()), ($weak ? 'weak crypto' : ())), status => 'fail' }
        if $expired || $weak;

    my $status = $pq_chain ? 'post-quantum' : $bad ? 'weak' : 'classical';
    return {
        score => $alg + $life, maxScore => 40, status => $status,
        label => $pq_chain ? 'Post-quantum' : 'Classical ' . $leaf->{key_label},
        headline => $leaf->{key_label} . ' leaf certificate',
        summary => $p256ca ? 'This chain includes an ECDSA P-256 CA key. Chrome stops trusting P-256 CA keys on March 15, 2027.'
                 : $pq_chain ? 'The certificate chain uses post-quantum signatures.'
                 : 'Public WebPKI post-quantum certificates are not available yet (browsers target Merkle Tree Certificates around 2027). Strengthen classical keys and automate short-lived certificates in the meantime.',
        checks => \@checks,
    }, { p256ca => $p256ca ? 1 : 0, name_mismatch => $mismatch ? 1 : 0, name => $cs->{name}, leaf_pts => $lp, days => $days, bad => $bad ? 1 : 0, pq_chain => $pq_chain ? 1 : 0 };
}

sub recommendations {
    my ($pr, $kex, $ci) = @_;
    my @r;
    my $cbits = defined $pr->{cipher} ? (cipher_label(cipher_name($pr->{cipher})))[1] : 0;
    my $v = $pr->{versions};
    my $tls13 = ($pr->{tls_version} // '') eq 'TLSv1.3';
    push @r, { priority => 'now', title => 'Enable TLS 1.3',
               detail => 'TLS 1.3 is required for any post-quantum key exchange.' } unless $tls13;
    push @r, { priority => 'now', title => 'Enable X25519MLKEM768 hybrid key exchange',
               detail => 'Upgrade the TLS terminator (OpenSSL 3.5+, BoringSSL, or your CDN setting) so TLS 1.3 clients offering X25519MLKEM768 negotiate it.' }
        if $tls13 && $kex < 45;
    push @r, { priority => 'now', title => 'Disable TLS 1.0 and 1.1',
               detail => 'Deprecated protocol versions are still accepted and cost points.' } if $v->{TLSv1} || $v->{TLSv1_1};
    push @r, { priority => 'now', title => 'Disable static RSA key exchange',
               detail => 'TLS_RSA_WITH_* suites have no forward secrecy; recorded traffic is decryptable if the server key is ever broken.' } if $pr->{rsa_kex};
    push @r, { priority => 'now', title => 'Reissue the certificate from a chain without ECDSA P-256 CA keys',
               detail => "Chrome stops trusting P-256 CA keys on March 15, 2027; affected chains are capped at grade F after that date. Use a CA chain rooted in P-384 or RSA-3072+." } if $ci->{p256ca};
    push @r, { priority => 'now', title => "Serve a certificate valid for $ci->{name}",
               detail => 'The leaf certificate does not cover the requested server name, so clients using that name will fail validation.' } if $ci->{name_mismatch};
    push @r, { priority => 'now', title => 'Fix certificate chain problems',
               detail => 'The chain is expired, untrusted, or uses weak cryptography (RSA < 2048, SHA-1/MD5).' } if $ci->{bad} && !$ci->{name_mismatch};
    if (!$ci->{p256ca} && !$ci->{bad} && !$ci->{pq_chain} && defined $ci->{leaf_pts} && $ci->{leaf_pts} < 24) {
        push @r, { priority => 'next', title => 'Move server certificate key off P-256 to P-384 or RSA-3072',
                   detail => "Chrome and the NSA advisory strongly encourage migrating server leaf keys to P-384 or RSA-3072+. Keep issuance automated for Merkle Tree Certificates (Chrome targets 2027)." };
    }
    push @r, { priority => 'next', title => 'Shorten certificate lifetime to 100 days or less',
               detail => "Current certificate validity is $ci->{days} days. The CA/Browser Forum maximum is 200 days today and drops to 100 days in March 2027. Automated short-lived certs make algorithm transitions fast." }
        if !$ci->{p256ca} && !$ci->{bad} && defined $ci->{days} && $ci->{days} > 100;
    push @r, { priority => 'next', title => 'Prefer AES-256 for symmetric encryption',
               detail => 'CNSA 2.0 requires AES-256; the negotiated suite uses a smaller key.' }
        if $cbits > 0 && $cbits < 256;
    push @r, { priority => 'good', title => 'Traffic encryption is post-quantum ready',
               detail => 'Current browsers send X25519MLKEM768 by default, so their connections here are post-quantum.' } if $kex == 45;
    return \@r;
}

# $pr: probe summary { tls_version, cipher, group, hrr, fs, rsa_kex, versions{TLSv1..}, pq_hello_failed }
# $cs: { chain => [...], verified, trust_error } ; $now: epoch seconds.
sub score_host {
    my ($host, $pr, $cs, $now) = @_;
    my ($traffic, $kex) = score_traffic($pr);
    my ($certs, $ci)    = score_certs($cs, $now);
    my $total = $traffic->{score} + $certs->{score};
    my $grade = grade_for($total);
    $grade = 'F' if $ci->{p256ca} && $now >= $P256_CA_DEADLINE;

    my $verdict = ucfirst(($traffic->{status} eq 'post-quantum' ? 'post-quantum' : 'classical') . ' traffic, '
                          . ($certs->{status} eq 'post-quantum' ? 'post-quantum' : 'classical') . ' certificates');
    my $g = $pr->{group};
    return {
        domain => $host, overallScore => $total, grade => $grade, verdict => $verdict,
        traffic => $traffic, certificates => $certs,
        chain => [ map { chain_json($_, $now) } @{ $cs->{chain} || [] } ],
        recommendations => recommendations($pr, $kex, $ci),
        raw => {
            tlsVersion => $pr->{tls_version}, minTlsVersion => min_version_label($pr->{versions}),
            supportedVersions => { map { $VERSION_LABEL{ $VERSION_WIRE{$_} } => ($pr->{versions}{$_} ? JSON::PP::true : JSON::PP::false) } @VERSIONS },
            acceptsRsaKeyExchange => defined $pr->{rsa_kex} ? ($pr->{rsa_kex} ? 'accepted' : 'rejected') : undef,
            cipherSuite => defined $pr->{cipher} ? cipher_name($pr->{cipher}) : undef,
            keyExchangeGroup => defined $g ? ($GROUP_NAME{$g} // 'unknown') : undef,
            keyExchangeHex => defined $g ? sprintf('0x%04x', $g) : undef,
            helloRetryRequest => $pr->{hrr} ? JSON::PP::true : JSON::PP::false,
            pqClientHelloRejected => $pr->{pq_hello_failed} ? JSON::PP::true : JSON::PP::false,
            forwardSecrecy => $pr->{fs} ? JSON::PP::true : JSON::PP::false,
            authorized => defined $cs->{verified} ? ($cs->{verified} ? JSON::PP::true : JSON::PP::false) : undef,
            authorizationError => $cs->{trust_error},
            probeMethod => 'pq-client-hello',
        },
    };
}

sub chain_json {
    my ($c, $now) = @_;
    my $dn = sub { my ($cn, $o) = @_; return defined $cn ? (defined $o ? "$cn ($o)" : $cn) : ($o // '') };
    return {
        role => $c->{role}, subject => $dn->($c->{subject_cn}, $c->{subject_o}),
        issuer => $dn->($c->{issuer_cn}, $c->{issuer_o}),
        validFrom => iso($c->{not_before}), validTo => iso($c->{not_after}),
        lifetimeDays => ceil(($c->{not_after} - $c->{not_before}) / 86400),
        daysRemaining => floor(($c->{not_after} - $now) / 86400),
        isExpired => $c->{not_after} < $now ? JSON::PP::true : JSON::PP::false,
        fingerprint256 => $c->{fingerprint},
        crypto => {
            signatureAlgorithmOid => $c->{sig_oid}, signatureAlgorithm => $c->{sig_name},
            isSignaturePostQuantum => $c->{sig_pq} ? JSON::PP::true : JSON::PP::false,
            isSignatureWeak => $c->{sig_weak} ? JSON::PP::true : JSON::PP::false,
            publicKeyType => $c->{key_type}, publicKeyLabel => $c->{key_label},
            publicKeyBits => $c->{key_bits}, curve => $c->{curve},
            isKeyPostQuantum => $c->{key_pq} ? JSON::PP::true : JSON::PP::false,
        },
    };
}

sub iso { my @t = gmtime $_[0]; return sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ', $t[5] + 1900, $t[4] + 1, @t[3, 2, 1, 0]) }

# --------------------------------------------------------------------------
# Host scan
# --------------------------------------------------------------------------

# Returns { hostname, results => {TLSv1 => '✅'|'❌', ...}, notes, pqc => report|undef }.
sub scan_host {
    my ($hostname, $pqc, $sni) = @_;
    $sni = $hostname unless defined $sni && length $sni;
    my (%results, $notes);
    $notes = '';

    my $can_connect = 0;
    eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm(5);
        my $sock = IO::Socket::INET->new(PeerHost => $hostname, PeerPort => $PORT, Timeout => 5);
        if ($sock) { close($sock); $can_connect = 1 }
        alarm(0);
    };
    if (!$can_connect) {
        my $err = $@ ? $@ : "connection failed";
        chomp $err;
        $notes = "Cannot connect to $hostname:$PORT - $err";
        $results{$_} = '❌' for @VERSIONS;
        return { hostname => $hostname, sni => $sni, results => \%results, notes => $notes,
                 pqc => $pqc ? { domain => $hostname, overallScore => undef, grade => 'N/A',
                                 verdict => 'Unreachable', error => $notes } : undef };
    }

    my %supported;
    # Probe modern versions first. If both 1.3 and 1.2 time out the host is not speaking TLS, so skip
    # the legacy probes (5s each). Legacy timeouts alone prove nothing: firewalls often drop old hellos.
    my $silent = 0;
    for my $ver (reverse @VERSIONS) {
        if ($silent >= 2) {
            $supported{$ver} = 0;
            $results{$ver}   = "❌";
            next;
        }
        my ($ok, $r) = probe_version($hostname, $ver, $sni);
        $supported{$ver} = $ok;
        $results{$ver}   = $ok ? "✅" : "❌";
        $silent++ if $r->{kind} eq "timeout" && $ver =~ /^TLSv1_[23]$/;
        $notes .= ($notes ? "; " : "") . "$ver: $r->{kind}" if $r->{kind} =~ /^(timeout|error)$/;
    }
    if ($silent >= 2) {
        $notes .= ($notes ? "; " : "") . "no TLS response, remaining probes skipped";
        return { hostname => $hostname, sni => $sni, results => \%results, notes => $notes,
                 pqc => $pqc ? { domain => $hostname, overallScore => undef, grade => "N/A", verdict => "No TLS response", error => $notes } : undef };
    }
    return { hostname => $hostname, sni => $sni, results => \%results, notes => $notes, pqc => undef } unless $pqc;

    my $pr = probe_pq($hostname, $sni);
    if ($pr->{error}) {
        # Fall back to what the version probes learned.
        $pr->{tls_version} //= $supported{TLSv1_3} ? 'TLSv1.3' : $supported{TLSv1_2} ? 'TLSv1.2' : undef;
        $notes .= ($notes ? '; ' : '') . "PQ probe: $pr->{error}";
        if ($supported{TLSv1_3}) {              # key exchange unobserved: do not score it as classical
            return { hostname => $hostname, sni => $sni, results => \%results, notes => $notes,
                     pqc => { domain => $hostname, overallScore => undef, grade => "N/A",
                              verdict => "PQ probe failed", error => "PQ probe: $pr->{error}" } };
        }
    }
    $notes .= ($notes ? '; ' : '') . 'PQ ClientHello rejected (large-hello intolerance?)' if $pr->{pq_hello_failed} && !$pr->{error};
    $pr->{versions} = \%supported;
    $pr->{rsa_kex}  = $supported{TLSv1_2} ? probe_rsa_kex($hostname, $sni) : 0;
    $pr->{fs}       = (($pr->{tls_version} // '') eq 'TLSv1.3'
                       || (defined $pr->{cipher} && cipher_name($pr->{cipher}) =~ /^TLS_(?:ECDHE|DHE)_/)) ? 1 : 0;

    my $cs = { chain => [] };
    eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm(20);
        my $f = fetch_chain($hostname, $sni);
        alarm(0);
        $cs = { %$f, chain => build_chain(@{ $f->{certs} }) };
        $notes .= ($notes ? '; ' : '') . $f->{error} if $f->{error};
        $notes .= ($notes ? "; " : "") . "chain not verified (no CA bundle)" if !defined $f->{verified} && !$f->{error};
    };
    if ($@) { my $e = $@; chomp $e; alarm(0); $notes .= ($notes ? '; ' : '') . "cert chain: $e"; $cs->{error} = $e }

    return { hostname => $hostname, sni => $sni, results => \%results, notes => $notes,
             pqc => score_host($hostname, $pr, $cs, time) };
}

# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

my %ICON = (pass => '✅', warn => '⚠️ ', fail => '❌', info => 'ℹ️ ');

sub bytes_of { my $s = shift // ''; utf8::encode($s) if utf8::is_utf8($s); return $s }

sub print_detail {
    my ($r) = @_;
    my $p = $r->{pqc};
    my $sn = ($r->{sni} // $r->{hostname}) ne $r->{hostname} ? " (SNI: $r->{sni})" : '';
    if (!defined $p->{overallScore}) { print "\n$r->{hostname}$sn: $p->{error}\n"; return }
    printf "\n=== %s%s - PQC readiness: %d/100 (%s) ===\n%s\n", $r->{hostname}, $sn, $p->{overallScore}, $p->{grade}, $p->{verdict};
    for my $sec (['Traffic encryption', $p->{traffic}], ['Certificates', $p->{certificates}]) {
        printf "\n%s  %d/%d  - %s\n", $sec->[0], $sec->[1]{score}, $sec->[1]{maxScore}, $sec->[1]{headline};
        printf "  %s %-28s %s\n", $ICON{ $_->{status} } // ' ', $_->{label}, bytes_of($_->{value}) for @{ $sec->[1]{checks} };
    }
    if (@{ $p->{chain} }) {
        print "\nCertificate chain\n";
        printf "  %-12s %-40s %-14s %s\n", $_->{role}, substr(bytes_of($_->{subject}), 0, 40),
            $_->{crypto}{publicKeyLabel}, "$_->{crypto}{signatureAlgorithm}, $_->{lifetimeDays}d ($_->{daysRemaining}d left)"
            for @{ $p->{chain} };
    }
    print "\nRecommendations\n";
    printf "  [%s] %s\n        %s\n", $_->{priority}, $_->{title}, $_->{detail} for @{ $p->{recommendations} };
    print "\nNotes: $r->{notes}\n" if $r->{notes};
}

# One line of a --file list: "host" or "host,sni". Returns (host, sni) or () for an unusable line.
# A line without a comma is returned untouched, exactly as before SNI overrides existed.
sub parse_host_line {
    my ($line) = @_;
    return ($line) unless $line =~ /,/;
    my ($host, $sni) = map { s/^\s+|\s+$//gr } split /,/, $line, 2;
    return unless length $host;
    return ($host, length $sni ? $sni : undef);
}

sub csv_field { my $f = shift // ''; return $f =~ /[",\n]/ ? '"' . ($f =~ s/"/""/gr) . '"' : $f }

sub kex_text { my $p = shift->{pqc}; return '' unless $p && $p->{raw}; return $p->{raw}{keyExchangeGroup} // 'n/a' }

sub main {
    local @ARGV = @_;
    my ($csv, $file, $pqc, $json, $detail, $sni_opt) = (0, '', 0, 0, 0, undef);
    GetOptions('csv' => \$csv, 'file=s' => \$file, 'pqc' => \$pqc, 'json' => \$json, 'detail' => \$detail,
               'sni=s' => \$sni_opt) or return 2;
    $pqc = 1 if $json || $detail;
    die "Use either --csv or --json, not both\n" if $csv && $json;
    die "--detail prints text reports and cannot be combined with --csv or --json\n" if $detail && ($csv || $json);

    my @hosts;                                       # [host, per-line sni or undef]
    if ($file) {
        open my $fh, '<', $file or die "Cannot open file $file: $!\n";
        while (<$fh>) {
            chomp;
            next unless $_;
            my @h = parse_host_line($_) or next;
            push @hosts, [@h];
        }
        close $fh;
    } else {
        my $hostname = shift @ARGV or die "Usage: $0 [--pqc] [--detail] [--csv|--json] [--sni <name>] [--file <file>] <hostname>\n";
        @hosts = ([$hostname]);
    }

    # A per-line SNI overrides --sni.
    my @host_results = map { scan_host($_->[0], $pqc, $_->[1] // $sni_opt) } @hosts;
    my $show_sni = grep { ($_->{sni} // $_->{hostname}) ne $_->{hostname} } @host_results;

    if ($json) {
        my $enc = JSON::PP->new->ascii->canonical->pretty;
        my @out = map { $_->{pqc} } @host_results;
        for my $i (0 .. $#out) {
            $out[$i]{notes} = $host_results[$i]{notes} if $host_results[$i]{notes};
            $out[$i]{sni}   = $host_results[$i]{sni}   if $host_results[$i]{sni} ne $host_results[$i]{hostname};
        }
        print $enc->encode(@out == 1 && !$file ? $out[0] : \@out);
        return 0;
    }

    my @cols = (['Hostname', 30], ($show_sni ? (['SNI', 20]) : ()), ['TLSv1.0', 10], ['TLSv1.1', 10], ['TLSv1.2', 10], ['TLSv1.3', 10]);
    push @cols, (['KeyExchange', 20], ['Score', 5], ['Grade', 5], ['Verdict', 45]) if $pqc;
    push @cols, ['Notes', 20];
    my @cells = map {
        my $r = $_;
        my $p = $r->{pqc};
        [ $r->{hostname}, ($show_sni ? ($r->{sni} ne $r->{hostname} ? $r->{sni} : '') : ()), @{ $r->{results} }{@VERSIONS},
          ($pqc ? (kex_text($r), $p->{overallScore} // 'n/a', $p->{grade} // 'N/A', $p->{verdict} // '') : ()),
          $r->{notes} ];
    } @host_results;

    if ($csv) {
        print join(',', 'Hostname', ($show_sni ? ('SNI') : ()), 'TLSv1.0', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3',
                        ($pqc ? ('KeyExchange', 'Score', 'Grade', 'Verdict') : ()), 'Notes'), "\n";
        print join(',', map { csv_field($_) } @$_), "\n" for @cells;
    } else {
        for my $c (@cells) {                         # widen columns to fit content
            for my $i (0 .. $#cols) {
                $cols[$i][1] = length $c->[$i] if length $c->[$i] > $cols[$i][1] && $c->[$i] !~ /^(?:✅|❌)$/;
            }
        }
        printf '%-*s | ' x $#cols . '%-*s' . "\n", map { ($_->[1], $_->[0]) } @cols;
        print join('-+-', map { '-' x $_->[1] } @cols), "\n";
        for my $c (@cells) {
            # Emoji cells are 3 bytes but 2 columns wide; pad one extra byte.
            printf '%-*s | ' x $#cols . '%-*s' . "\n",
                map { ($cols[$_][1] + ($c->[$_] =~ /^(?:✅|❌)$/ ? 1 : 0), $c->[$_]) } 0 .. $#cols;
        }
        # A single host always gets the full report; --detail extends that to every host in a batch.
        if ($pqc && ($detail || @host_results == 1)) {
            print_detail($_) for grep { $_->{pqc} } @host_results;
        }
    }
    return 0;
}

exit(main(@ARGV)) unless caller;
1;
