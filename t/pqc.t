#!/usr/bin/perl
# Offline unit tests for tlspy.pl (no network). Run: prove -v t/
use strict;
use warnings;
use Test::More;
use File::Basename qw(dirname);
use MIME::Base64 qw(decode_base64);
use Time::Local qw(timegm);
use IO::Socket::INET;
use POSIX ();
use JSON::PP ();
use IO::Socket::SSL;
use Net::SSLeay;

my $root = dirname(dirname(__FILE__));
require "$root/tlspy.pl";                     # modulino: main() is skipped when required

# ---- helpers -------------------------------------------------------------
sub pem_der {
    my $f = shift;
    open my $fh, '<', "$root/t/fixtures/$f.pem" or die "$f: $!";
    local $/;
    my $pem = <$fh>;
    $pem =~ s/-----[^-]+-----|\s+//g;
    return decode_base64($pem);
}
sub u24 { substr(pack('N', $_[0]), 1) }
sub sh_record {                               # build a ServerHello record
    my (%o) = @_;
    my $ext = '';
    $ext .= pack('nnn', 43, 2, $o{version}) if $o{version};
    if (defined $o{group}) {    # real format: group | key_exchange<2-byte len> (HRR sends the group only)
        my $sh = $o{share};
        $ext .= defined $sh ? pack("nnnn", 51, 4 + length $sh, $o{group}, length $sh) . $sh
                             : pack("nnn", 51, 2, $o{group});
    }
    my $body = pack('n', 0x0303) . ($o{random} // ("\x11" x 32)) . "\x00"
             . pack('n', $o{cipher}) . "\x00" . pack('n', length $ext) . $ext;
    my $hs = "\x02" . u24(length $body) . $body;
    return "\x16\x03\x03" . pack('n', length $hs) . $hs;
}
sub cert {                                    # synthetic parsed-chain entry
    my (%c) = (role => 'leaf', key_type => 'ECDSA', key_label => 'ECDSA P-384', key_bits => 384, curve => 'P-384',
               key_pq => 0, key_weak => 0, sig_name => 'ECDSA with SHA-384', sig_weak => 0, sig_pq => 0,
               not_before => timegm(0, 0, 0, 1, 0, 2026), not_after => timegm(0, 0, 0, 1, 3, 2026), @_);
    return \%c;
}
my $NOW = timegm(0, 0, 0, 20, 2, 2026);       # 2026-03-20, inside the default cert validity

# ---- DER / X.509 ---------------------------------------------------------
is(main::oid_decode("\x2a\x86\x48\xce\x3d\x02\x01"), '1.2.840.10045.2.1', 'oid_decode ecPublicKey');
is(main::oid_decode("\x60\x86\x48\x01\x65\x03\x04\x03\x12"), '2.16.840.1.101.3.4.3.18', 'oid_decode ML-DSA-65');

my %want = (
    p256    => ['ECDSA P-256', 256, 'ECDSA with SHA-256'],
    p384    => ['ECDSA P-384', 384, 'ECDSA with SHA-384'],
    rsa2048 => ['RSA-2048',   2048, 'RSA with SHA-256'],
    ed25519 => ['Ed25519',     256, 'Ed25519'],
);
for my $f (sort keys %want) {
    my $c = main::parse_cert(pem_der($f));
    is($c->{key_label}, $want{$f}[0], "$f key label");
    is($c->{key_bits},  $want{$f}[1], "$f key bits");
    is($c->{sig_name},  $want{$f}[2], "$f signature");
    ok($c->{self_signed}, "$f self-signed");
    ok(!$c->{key_pq} && !$c->{sig_weak}, "$f not PQ, not weak");
    my $days = ($c->{not_after} - $c->{not_before}) / 86400;
    ok($days > 3649 && $days < 3651, "$f validity ~3650 days");
}
is(main::parse_cert(pem_der('p256'))->{subject_o}, 'tlspy test', 'subject O parsed');
is(main::pq_sig_oid_name('2.16.840.1.101.3.4.3.18'), 'ML-DSA-65', 'ML-DSA OID recognised');
ok(!main::pq_sig_oid_name('1.2.840.10045.4.3.3'), 'ECDSA OID is not PQ');
is(main::build_chain(pem_der('p256'))->[0]{role}, 'root', 'lone self-signed cert is root');

# ---- ClientHello ---------------------------------------------------------
my $key = main::mlkem768_like_key();
is(length $key, 1184, 'ML-KEM-768 style key is 1184 bytes');
my $maxcoef = 0;
for my $i (0 .. 3 * 128 - 1) {
    my ($b0, $b1, $b2) = unpack('C3', substr($key, $i * 3, 3));
    for my $c ($b0 | (($b1 & 0xf) << 8), ($b1 >> 4) | ($b2 << 4)) { $maxcoef = $c if $c > $maxcoef }
}
cmp_ok($maxcoef, '<', 3329, 'all 12-bit coefficients are < q (3329)');

my $hello = main::build_client_hello(host => 'example.com', tls13 => 1, versions => [0x0304, 0x0303],
    ciphers => [0x1302, 0xc02f], groups => [0x11ec, 0x001d], shares => [0x11ec, 0x001d]);
my ($rt, $rv, $rl) = unpack('Cnn', $hello);
is($rt, 22, 'record type is handshake');
is($rl, length($hello) - 5, 'record length consistent');
is(ord(substr($hello, 5, 1)), 1, 'handshake type is ClientHello');
is(unpack('N', "\0" . substr($hello, 6, 3)), $rl - 4, 'handshake length consistent');
like($hello, qr/example\.com/, 'SNI present');
like($hello, qr/\x00\x2b\x00\x05\x04\x03\x04\x03\x03/, 'supported_versions = 1.3,1.2');
my $share_hdr = pack('nn', 0x11ec, 1184 + 32);
ok(index($hello, $share_hdr) >= 0, 'X25519MLKEM768 key share is 1216 bytes');
unlike(main::build_client_hello(host => '192.0.2.1', version => 0x0303, ciphers => [0x002f], groups => [0x17]),
       qr/\x00\x00\x00\x0e/, 'no SNI for IP literals');

# ---- ServerHello parsing -------------------------------------------------
my $r = main::parse_server_response(sh_record(cipher => 0x1302, version => 0x0304, group => 0x11ec, share => 'x' x 1120));
is($r->{kind}, 'serverhello', 'TLS1.3 ServerHello parsed');
is($r->{version}, 0x0304, 'version from supported_versions');
is($r->{group}, 0x11ec, 'key_share group');
is($r->{cipher}, 0x1302, 'cipher');
ok(!$r->{hrr}, 'not an HRR');
is($r->{keylen}, 1120, 'server share length');

$r = main::parse_server_response(sh_record(cipher => 0x1302, version => 0x0304, group => 0x001d,
    random => pack('H*', 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c')));
ok($r->{hrr}, 'HelloRetryRequest detected');
is($r->{group}, 0x001d, 'HRR selected group');

$r = main::parse_server_response(sh_record(cipher => 0xc02f));
is($r->{version}, 0x0303, 'TLS1.2 ServerHello falls back to legacy version');
ok(!defined $r->{group}, 'no group in TLS1.2 ServerHello');

is(main::parse_server_response("\x15\x03\x03\x00\x02\x02\x46")->{desc}, 70, 'alert description parsed');
is(main::parse_server_response("\x16\x03\x03")->{kind}, 'incomplete', 'short buffer is incomplete');
my $full = sh_record(cipher => 0x1302, version => 0x0304, group => 0x001d, share => 'y' x 32);
is(main::parse_server_response(substr($full, 0, length($full) - 10))->{kind}, 'incomplete', 'truncated record is incomplete');

# ---- Scoring -------------------------------------------------------------
my %pq = (tls_version => 'TLSv1.3', cipher => 0x1302, group => 0x11ec, fs => 1, rsa_kex => 0,
          versions => { TLSv1 => 0, TLSv1_1 => 0, TLSv1_2 => 1, TLSv1_3 => 1 });
my $sample = {
    verified => 1,
    chain => [
        cert(role => 'leaf', key_label => 'ECDSA P-256', key_bits => 256, curve => 'P-256',
             not_before => timegm(0, 0, 0, 11, 1, 2026), not_after => timegm(59, 59, 23, 11, 1, 2027)),
        cert(role => 'intermediate', not_before => timegm(0, 0, 0, 14, 3, 2021), not_after => timegm(59, 59, 23, 13, 3, 2031)),
        cert(role => 'root',         not_before => timegm(0, 0, 0, 1, 7, 2013),  not_after => timegm(0, 0, 12, 15, 0, 2038)),
    ],
};
my $now = timegm(6, 38, 19, 9, 11, 2026);     # fixed date so day counts are deterministic
my $rep = main::score_host('example.com', {%pq}, $sample, $now);
is($rep->{traffic}{score}, 60, 'sample: traffic 60/60');
is($rep->{certificates}{score}, 6, 'sample: certificates 6/40 (P-256 leaf 2 + 366d lifetime 4)');
is($rep->{overallScore}, 66, 'sample: total 66');
is($rep->{grade}, 'B', 'sample: grade B');
is($rep->{verdict}, 'Post-quantum traffic, classical certificates', 'verdict string');
is($rep->{certificates}{checks}[2]{value}, '366 days (64d remaining)', 'validity check text');
is_deeply([map { $_->{priority} } @{ $rep->{recommendations} }], [qw(next next good)], 'recommendation priorities');

# Classical X25519 on TLS1.3: 0 key-exchange points, 15 protocol points
my $cl = main::score_host('x', { %pq, group => 0x001d }, { verified => 1, chain => [cert(role => 'leaf'), cert(role => 'intermediate')] }, $NOW);
is($cl->{traffic}{score}, 15, 'X25519 gets 0 kex points + 15 protocol');
ok((grep { $_->{title} =~ /X25519MLKEM768/ } @{ $cl->{recommendations} }), 'recommends enabling ML-KEM hybrid');
# Legacy Kyber draft = 30; P-384 = 18
is(main::score_host('x', { %pq, group => 0x6399 }, $sample, $now)->{traffic}{score}, 45, 'Kyber draft: 30 + 15');
is(main::score_host('x', { %pq, group => 0x0018 }, $sample, $now)->{traffic}{score}, 33, 'P-384: 18 + 15');
# TLS 1.0 enabled: protocol points drop 15 -> 5
is(main::score_host('x', { %pq, versions => { %{ $pq{versions} }, TLSv1 => 1 } }, $sample, $now)->{traffic}{score}, 50, 'TLS1.0 enabled: 45 + 5');
# TLS 1.2-only with ECDHE
is(main::score_host('x', { tls_version => 'TLSv1.2', cipher => 0xc02f, group => undef, fs => 1, rsa_kex => 0,
    versions => { TLSv1 => 0, TLSv1_1 => 0, TLSv1_2 => 1, TLSv1_3 => 0 } }, $sample, $now)->{traffic}{score}, 8, 'TLS1.2 ECDHE: 8');

# P-256 CA: whole cert pillar is 0; grade forced to F on/after 2027-03-15
my $p256ca = { verified => 1, chain => [ cert(role => 'leaf', not_after => timegm(0, 0, 0, 1, 3, 2026)),
    cert(role => 'intermediate', key_label => 'ECDSA P-256', key_bits => 256, curve => 'P-256') ] };
my $p = main::score_host('x', {%pq}, $p256ca, $NOW);
is($p->{certificates}{score}, 0, 'P-256 CA chain forfeits all certificate points');
is($p->{grade}, 'C', 'P-256 CA before deadline: grade from score (60 -> C)');
is(main::score_host('x', {%pq}, $p256ca, timegm(0, 0, 0, 16, 2, 2027))->{grade}, 'F', 'P-256 CA after 2027-03-15: F');
# (leaf validity check uses $NOW; the cert above is fine to be expired at 2027 for this grade-cap test)

# Full PQ chain with 90-day cert: 60 + 28 + 12 = 100 -> A+
my $pqchain = { verified => 1, chain => [ map { cert(role => $_, key_pq => 1, key_type => 'ML-DSA', key_label => 'ML-DSA-65', key_bits => 0, curve => undef,
    not_before => timegm(0, 0, 0, 1, 0, 2026), not_after => timegm(0, 0, 0, 1, 2, 2026) + 40 * 86400) } qw(leaf intermediate) ] };
my $a = main::score_host('x', {%pq}, $pqchain, $NOW);
is($a->{overallScore}, 100, 'full PQ chain + PQ kex scores 100');
is($a->{grade}, 'A+', 'grade A+');
# Untrusted / expired chains lose algorithm and lifetime points
my $bad = main::score_host('x', {%pq}, { %$sample, verified => 0, trust_error => 'self signed certificate' }, $now);
is($bad->{certificates}{score}, 0, 'untrusted chain scores 0');
# RSA lifetimes / key strength tiers
my $rsa = sub { cert(role => 'leaf', key_type => 'RSA', key_label => "RSA-$_[0]", key_bits => $_[0], key_weak => ($_[0] < 2048 ? 1 : 0),curve => undef, not_after => timegm(0, 0, 0, 1, 0, 2026) + $_[1] * 86400) };
is(main::score_host('x', {%pq}, { verified => 1, chain => [$rsa->(2048, 90),  cert(role => 'root')] }, $NOW)->{certificates}{score}, 18 + 12, 'RSA-2048, 90d = 18 + 12');
is(main::score_host('x', {%pq}, { verified => 1, chain => [$rsa->(3072, 150), cert(role => 'root')] }, $NOW)->{certificates}{score}, 24 + 8,  'RSA-3072, 150d = 24 + 8');
is(main::score_host('x', {%pq}, { verified => 1, chain => [$rsa->(1024, 90),  cert(role => 'root')] }, $NOW)->{certificates}{score}, 0, 'RSA-1024 is weak: 0');

is(main::grade_for($_->[0]), $_->[1], "grade_for($_->[0]) = $_->[1]") for ([100, 'A+'], [96, 'A'], [88, 'A'], [87, 'A-'], [82, 'A-'], [81, 'B+'], [75, 'B+'], [74, 'B'], [65, 'B'], [64, 'C'], [50, 'C'], [49, 'D'], [35, 'D'], [34, 'F'], [0, 'F']);

# ---- Remote-controlled text is sanitized -----------------------------------
{
    my $txt  = "a\e[2Jb!";
    my $val  = "\x0c" . chr(length $txt) . $txt;                      # UTF8String with an ESC sequence
    my $oid  = "\x06\x03\x55\x04\x03";                            # 2.5.4.3 commonName
    my $atv  = "\x30" . chr(length($oid . $val)) . $oid . $val;
    my $set  = "\x31" . chr(length $atv) . $atv;
    is(main::der_name($set)->{CN}, 'a?[2Jb!', 'control characters in cert names are replaced');
}

# ---- Network code against a scripted local server --------------------------
# Child accepts connections in order; reply N is sent to connection N ('' = just close).
my @kids;
our $CAPTURE;                                   # when set before fork, the child appends each received hello to this file
sub fake_server {
    my @replies = @_;
    my $l = IO::Socket::INET->new(Listen => 10, LocalAddr => '127.0.0.1', LocalPort => 0, ReuseAddr => 1) or die "listen: $!";
    my $pid = fork // die "fork: $!";
    if (!$pid) {
        while (my $c = $l->accept) {
            my $reply = @replies ? shift @replies : '';
            sysread($c, my $buf, 65536);
            if (defined $CAPTURE && open my $cap, '>>', $CAPTURE) { print $cap $buf; close $cap }
            syswrite($c, $reply) if length $reply;
            close $c;
        }
        POSIX::_exit(0);
    }
    push @kids, $pid;
    return $l->sockport;
}
END { kill 'TERM', @kids if @kids }

my $sh13  = sh_record(cipher => 0x1302, version => 0x0304, group => 0x11ec, share => 'x' x 1120);
my $alert = "\x15\x03\x03\x00\x02\x02\x46";
$main::PORT = fake_server(($sh13) x 8);
my $hello13 = main::build_client_hello(host => 'localhost', tls13 => 1, ciphers => [0x1302], groups => [0x001d], shares => [0x001d]);
$r = main::exchange('127.0.0.1', $main::PORT, $hello13, 3);
is($r->{kind}, 'serverhello', 'exchange: reads a ServerHello over a real socket');
is($r->{group}, 0x11ec, 'exchange: parsed key_share group');
my ($ok) = main::probe_version('127.0.0.1', 'TLSv1_3');
ok($ok, 'probe_version: TLS 1.3 accepted');
($ok) = main::probe_version('127.0.0.1', 'TLSv1_2');
ok(!$ok, 'probe_version: a 1.3 ServerHello does not count as TLS 1.2');
my $pqr = main::probe_pq('127.0.0.1');
is($pqr->{group}, 0x11ec, 'probe_pq: negotiated X25519MLKEM768');
is($pqr->{tls_version}, 'TLSv1.3', 'probe_pq: TLS 1.3');
ok(!$pqr->{pq_hello_failed}, 'probe_pq: PQ hello was accepted');

$main::PORT = fake_server();                                   # always closes
is(main::exchange('127.0.0.1', $main::PORT, $hello13, 3)->{kind}, 'closed', 'exchange: server closing is reported');
$main::PORT = fake_server(($alert) x 4);
$pqr = main::probe_pq('127.0.0.1');
is($pqr->{error}, 'alert 70', 'probe_pq: alert reported');
ok($pqr->{pq_hello_failed}, 'probe_pq: flags the rejected PQ hello');

# Host speaks TLS 1.3 but the PQ probe gets nothing back: must be N/A, not graded "classical".
# Connection order: connectivity check, 1.3, 1.2, 1.1, 1.0, PQ hello, classical retry.
$main::PORT = fake_server('', $sh13, $alert, $alert, $alert, '', '');
my $scan = main::scan_host('127.0.0.1', 1);
is($scan->{results}{TLSv1_3}, "\xe2\x9c\x85", 'scan_host: TLS 1.3 shown as supported');
is($scan->{pqc}{grade}, 'N/A', 'failed PQ probe on a TLS 1.3 host is N/A');
is($scan->{pqc}{verdict}, 'PQ probe failed', 'verdict says the probe failed');
ok(!defined $scan->{pqc}{overallScore}, 'no score is invented');

# ---- CLI option handling -----------------------------------------------------
for my $flags (['--detail', '--csv'], ['--detail', '--json']) {
    my $ok = eval { main::main(@$flags, '127.0.0.1'); 1 };
    like($@, qr/--detail .* cannot be combined/, "@$flags is rejected before any scanning");
}
eval { main::main('--csv', '--json', '127.0.0.1') };
like($@, qr/either --csv or --json/, '--csv with --json is rejected');

# ---- SNI override ----------------------------------------------------------------
is_deeply([main::parse_host_line('a.test')],                 ['a.test'],            'host line: plain host');
is_deeply([main::parse_host_line('  a.test ')],              ['  a.test '],         'host line: no comma is returned untouched (as before)');
is_deeply([main::parse_host_line('a.test,b.test')],          ['a.test', 'b.test'],  'host line: host,sni');
is_deeply([main::parse_host_line(' a.test , b.test ')],      ['a.test', 'b.test'],  'host line: whitespace around fields trimmed');
is_deeply([main::parse_host_line('a.test,')],                ['a.test', undef],     'host line: empty sni means none');
is_deeply([main::parse_host_line(',b.test')],                [],                    'host line: missing host is skipped');

# What actually goes on the wire: connect to 127.0.0.1, name in SNI is the override.
{
    my $tmp = "$root/t/.capture.$$";
    unlink $tmp;
    local $CAPTURE = $tmp;
    $main::PORT = fake_server(($sh13) x 10);
    main::probe_version('127.0.0.1', 'TLSv1_3', 'sni13.example.test');
    main::probe_version('127.0.0.1', 'TLSv1_2', 'sni12.example.test');
    main::probe_pq('127.0.0.1', 'snipq.example.test');
    main::probe_rsa_kex('127.0.0.1', 'snirsa.example.test');
    main::probe_version('127.0.0.1', 'TLSv1_3');                      # no override: IP literals never get SNI
    open my $fh, '<', $tmp or die "capture: $!";
    local $/; my $wire = <$fh>; close $fh; unlink $tmp;
    for my $n (qw(sni13 sni12 snipq snirsa)) { like($wire, qr/\Q$n\E\.example\.test/, "$n probe sends the override as SNI") }
    my $before_default = () = $wire =~ /\x16\x03\x01/g;
    is($before_default, 5, 'five ClientHellos captured');
}

# The certificate fetch goes through IO::Socket::SSL: the ClientHello it sends must carry the override too.
{
    my $tmp = "$root/t/.capture.chain.$$";
    unlink $tmp;
    local $CAPTURE = $tmp;
    $main::PORT = fake_server('', '', '', '');                       # handshake never completes; we only inspect the hello
    my $f = main::fetch_chain('127.0.0.1', 'chain.example.test');
    ok(!@{ $f->{certs} }, 'fetch_chain: no certs from a server that never answers');
    open my $fh, '<', $tmp or die "capture: $!";
    local $/; my $wire = <$fh>; close $fh; unlink $tmp;
    like($wire, qr/chain\.example\.test/, 'chain fetch sends the override as SNI');
}

# Real TLS server with a throwaway self-signed cert (CN=wrong.example.test), generated here so no key is committed.
# Regression: a certificate that does not match the scanned name must not hide the CA trust result.
{
    my ($crt, $key) = ("$root/t/.srv.$$.crt", "$root/t/.srv.$$.key");
    Net::SSLeay::initialize();
    my $pk = Net::SSLeay::EVP_PKEY_new();
    Net::SSLeay::EVP_PKEY_assign_RSA($pk, Net::SSLeay::RSA_generate_key(2048, 65537));
    my $x = Net::SSLeay::X509_new();
    Net::SSLeay::X509_set_version($x, 2);
    Net::SSLeay::ASN1_INTEGER_set(Net::SSLeay::X509_get_serialNumber($x), 1);
    Net::SSLeay::X509_gmtime_adj(Net::SSLeay::X509_get_notBefore($x), 0);
    Net::SSLeay::X509_gmtime_adj(Net::SSLeay::X509_get_notAfter($x), 86400 * 30);
    Net::SSLeay::X509_set_pubkey($x, $pk);
    my $name = Net::SSLeay::X509_get_subject_name($x);
    Net::SSLeay::X509_NAME_add_entry_by_txt($name, 'CN', 0x1001, 'wrong.example.test', -1, 0);
    Net::SSLeay::X509_set_issuer_name($x, $name);
    Net::SSLeay::X509_sign($x, $pk, Net::SSLeay::EVP_sha256());
    for ([$crt, Net::SSLeay::PEM_get_string_X509($x)], [$key, Net::SSLeay::PEM_get_string_PrivateKey($pk)]) {
        open my $o, '>', $_->[0] or die "$_->[0]: $!"; print $o $_->[1]; close $o;
    }
    my $srv = IO::Socket::SSL->new(Listen => 10, LocalAddr => '127.0.0.1', LocalPort => 0, ReuseAddr => 1,
        SSL_server => 1, SSL_cert_file => $crt, SSL_key_file => $key) or die "tls server: $SSL_ERROR";
    my $pid = fork // die;
    if (!$pid) { while (my $c = $srv->accept) { close $c } POSIX::_exit(0) }
    push @kids, $pid;
    $main::PORT = $srv->sockport;

    # Trust the generated cert as a CA, so only the name is wrong. (IO::Socket::SSL runs its own name check only
    # when the chain validated, which is exactly the case that used to abort the connection.)
    IO::Socket::SSL::set_client_defaults(SSL_ca_file => $crt);

    my $f = main::fetch_chain('localhost');                       # trusted, but CN does not match 'localhost'
    is(scalar @{ $f->{certs} }, 1, 'name mismatch: the chain is still retrieved');
    is($f->{verified}, 1, 'name mismatch: trust is still evaluated and reported (not "no CA bundle")');
    ok(!defined $f->{trust_error}, 'name mismatch: no trust error for a trusted chain');
    ok(!defined $f->{name_ok}, 'no SNI override: the name is not checked');

    $f = main::fetch_chain('localhost', 'wrong.example.test');
    is($f->{name_ok}, 1, 'SNI override matching the certificate: name check passes');
    is($f->{verified}, 1, 'SNI override: trust reported');
    $f = main::fetch_chain('localhost', 'other.example.test');
    is($f->{name_ok}, 0, 'SNI override not covered by the certificate: name check fails');
    is($f->{verified}, 1, 'SNI override mismatch still reports trust');
    IO::Socket::SSL::set_client_defaults(SSL_ca_file => undef);
    unlink $crt, $key;
}

# Hostname check feeds the score: mismatch fails the check and costs the certificate points
my $named = sub { +{ verified => 1, chain => [ cert(role => 'leaf'), cert(role => 'intermediate') ], @_ } };
my $ok_rep   = main::score_host('h', {%pq}, $named->(name => 'a.test', name_ok => 1), $NOW);
my $bad_rep  = main::score_host('h', {%pq}, $named->(name => 'a.test', name_ok => 0), $NOW);
my $none_rep = main::score_host('h', {%pq}, $named->(), $NOW);
ok(!(grep { $_->{label} eq 'Hostname match' } @{ $none_rep->{certificates}{checks} }), 'no name check without an SNI override');
is((grep { $_->{label} eq 'Hostname match' } @{ $ok_rep->{certificates}{checks} })[0]{status}, 'pass', 'matching name passes');
is($ok_rep->{certificates}{score}, $none_rep->{certificates}{score}, 'matching name does not change the score');
is((grep { $_->{label} eq 'Hostname match' } @{ $bad_rep->{certificates}{checks} })[0]{status}, 'fail', 'mismatch fails the check');
is($bad_rep->{certificates}{score}, 0, 'mismatch zeroes certificate points');
ok((grep { $_->{title} eq 'Serve a certificate valid for a.test' } @{ $bad_rep->{recommendations} }), 'mismatch recommendation names the SNI');
ok(!(grep { $_->{title} eq 'Fix certificate chain problems' } @{ $bad_rep->{recommendations} }), 'name-only problem is not reported as a chain problem');

# End to end through main(): output only changes when an override is in effect
sub run_main {
    my (@args) = @_;
    my $out = '';
    open my $fh, '>', \$out or die;
    my $old = select $fh;
    my $rc = eval { main::main(@args) };
    select $old;
    die $@ if $@;
    return $out;
}
my @scan = ('', $sh13, $alert, $alert, $alert);                        # connectivity, 1.3, 1.2, 1.1, 1.0
$main::PORT = fake_server(@scan);
my $plain = run_main('127.0.0.1');
unlike($plain, qr/\| SNI/, 'no SNI column without an override');

$main::PORT = fake_server(@scan);
my $tbl = run_main('--sni', 'sni.example.test', '127.0.0.1');
like($tbl, qr/^Hostname\s+\| SNI\s+\| TLSv1\.0/m, 'SNI column appears in the table');
like($tbl, qr/^127\.0\.0\.1\s+\| sni\.example\.test\s+\|/m, 'row shows the SNI used');

$main::PORT = fake_server(@scan);
my $csv = run_main('--sni', 'sni.example.test', '--csv', '127.0.0.1');
like($csv, qr/^Hostname,SNI,TLSv1\.0,/m, 'SNI column appears in CSV');
like($csv, qr/^127\.0\.0\.1,sni\.example\.test,/m, 'CSV row shows the SNI used');

# per-line SNI beats --sni; a line without one falls back to --sni
my $list = "$root/t/.hosts.$$";
open my $lf, '>', $list or die; print $lf "127.0.0.1,line.example.test\n127.0.0.1\n"; close $lf;
$main::PORT = fake_server(@scan, @scan);
my $mixed = run_main('--sni', 'opt.example.test', '--file', $list);
unlink $list;
like($mixed, qr/^127\.0\.0\.1\s+\| line\.example\.test\s+\|/m, 'per-line SNI used');
like($mixed, qr/^127\.0\.0\.1\s+\| opt\.example\.test\s+\|/m,  '--sni used for lines without one');

# JSON: "sni" only when it differs
$main::PORT = fake_server(@scan, $sh13);
my $js = JSON::PP::decode_json(run_main('--json', '--sni', 'sni.example.test', '127.0.0.1'));
is($js->{sni}, 'sni.example.test', 'JSON carries the SNI');
$main::PORT = fake_server(@scan, $sh13);
$js = JSON::PP::decode_json(run_main('--json', '127.0.0.1'));
ok(!exists $js->{sni}, 'JSON has no sni key without an override');

done_testing;
