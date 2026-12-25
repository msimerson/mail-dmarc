package Mail::DMARC::Report::Receive;
use strict;
use warnings;
use feature 'signatures';
use feature 'try';
no warnings 'experimental::try';    ## no critic (ProhibitNoWarnings)

our $VERSION = '2.20261225';

use Carp;
use Data::Dumper;
use Email::MIME;
use Email::Simple;
use Encode;
use File::Basename;
use IO::Uncompress::Unzip;
use IO::Uncompress::Gunzip;
use Module::Load;
use XML::LibXML;

use parent 'Mail::DMARC::Base';
require Mail::DMARC::Policy;
require Mail::DMARC::Report;
require Mail::DMARC::Report::Aggregate::Record;

sub from_imap($self) {
    try {
        load "Net::IMAP::Simple";
    }
    catch ($error) {
        croak "Net::IMAP::Simple seems to not work, is it installed? $error";
    }

    my $server = $self->config->{imap}{server} or croak "no imap server conf";
    my $folder = $self->config->{imap}{folder} or croak "no imap folder conf";
    my $a_done = $self->config->{imap}{a_done};
    my $f_done = $self->config->{imap}{f_done};
    my $port   = $self->config->{imap}{port} // 993;

    if ( $port != 143 ) {
        try {
            require IO::Socket::SSL;
        }
        catch ($error) {
            croak "Can't load IO::Socket::SSL: $error\n";
        }

        if ( defined $self->config->{imap}{SSL_verify_mode} ) {
            IO::Socket::SSL::set_ctx_defaults(
                SSL_verifycn_scheme => 'imap',
                SSL_verify_mode     => $self->config->{imap}{SSL_verify_mode},
            );
        }
    }

    no warnings qw(once);    ## no critic (Warn)
    my $imap = Net::IMAP::Simple->new(
        $server,
        port    => $port,
        use_ssl => $port != 143,
        )
        or do {
        ## no critic (PackageVar)
        my $err
            = $port == 143
            ? $Net::IMAP::Simple::errstr
            : $Net::IMAP::Simple::SSL::errstr;
        croak "Unable to connect to IMAP: $err\n";
        };

    print "connected to IMAP server $server:$port\n" if $self->verbose;

    $imap->login( $self->config->{imap}{user}, $self->config->{imap}{pass} )
        or croak "Login failed: " . $imap->errstr . "\n";

    print "\tlogged in\n" if $self->verbose;

    my $nm = $imap->select( $self->config->{imap}{folder} );
    $imap->expunge_mailbox( $self->config->{imap}{folder} );
    my @mess = $imap->search( 'UNSEEN', 'DATE' );
    if ( !@mess ) {

        # imap server might not support SORT extension *Gmail*
        @mess = $imap->search('UNSEEN');
    }

    print "\tfound " . scalar @mess . " messages\n" if $self->verbose;

    foreach my $i (@mess) {
        print $imap->seen($i) ? '*' : ' ';
        printf "[%03d] ", $i;
        my $message = $imap->get($i) or do {
            carp "unable to get message $i\n";
            next;
        };
        my $type = $self->from_email_simple( Email::Simple->new("$message") );
        next if !$type;
        my $done_box
            = $type eq 'aggregate' ? $a_done
            : $type eq 'forensic'  ? $f_done
            :                        croak "unknown type!";

        $imap->add_flags( $i, '\Seen' );
        if ($done_box) {
            $imap->copy( $i, $done_box ) or do {
                carp $imap->errstr;
                next;
            };
            $imap->add_flags( $i, '\Deleted' );
        }
    }

    $imap->quit;
    return 1;
}

sub from_file( $self, $file = undef ) {
    croak "missing message"        if !$file;
    croak "No such file $file: $!" if !-f $file;

    my $contents = $self->slurp($file);

    my $format
        = substr( $contents, 0, 2 ) eq "\x1f\x8b"   ? 'gz'
        : substr( $contents, 0, 4 ) eq "PK\x03\x04" ? 'zip'
        :                                           undef;
    if ($format) {
        my $xml = $self->inflate( $format, \$contents );
        $self->_init_for_file($file);
        return $self->handle_body($xml) ? 'aggregate' : undef;
    }

    # Detect XML by content (starts with optional BOM/whitespace then '<')
    if ( $contents =~ /\A(?:\xef\xbb\xbf)?\s*</ ) {
        $self->_init_for_file($file);
        return $self->handle_body($contents) ? 'aggregate' : undef;
    }

    return $self->from_email_simple( Email::Simple->new($contents) );
}

sub _init_for_file( $self, $file ) {
    $self->report->init();
    $self->{_envelope_to} = undef;
    $self->{_header_from} = undef;
    $self->get_submitter_from_filename( File::Basename::basename($file) );
    return;
}

sub from_mbox( $self, $file_name = undef ) {
    croak "missing mbox file" if !$file_name;
    open my $fh, '<:raw', $file_name or croak "unable to read $file_name: $!";
    my $count = $self->_receive_mbox($fh);
    close $fh;
    return $count;
}

sub _receive_mbox( $self, $fh ) {
    my ( $message, $count ) = ( undef, 0 );
    my $receive = sub {
        return if !defined $message;
        $self->from_email_simple( Email::Simple->new($message) );
        $count++;
    };

    while ( my $line = <$fh> ) {
        if ( 'From ' eq substr( $line, 0, 5 ) ) {
            $receive->();
            $message = '';
            next;
        }
        next if !defined $message;    # text before the first separator

        # mboxrd stores a body line beginning "From " as ">From "
        $line =~ s/^>(>*From )/$1/;
        $message .= $line;
    }
    $receive->();
    return $count;
}

sub from_email_simple( $self, $email ) {

    $self->report->init();
    $self->{_envelope_to} = undef;
    $self->{_header_from} = undef;
    $self->get_submitter_from_subject( $email->header('Subject') );
    my %from_subject = (
        uuid         => $self->report->aggregate->metadata->uuid,
        _envelope_to => $self->{_envelope_to},
        _header_from => $self->{_header_from},
    );

    my $rep_type;
    foreach my $part ( Email::MIME->new( $email->as_string )->parts ) {
        my ( $c_type, @ignore ) = split ';', ( $part->content_type || '' );
        next if $c_type =~ m{^text/(plain|html)$};
        if ( $c_type eq 'text/rfc822-headers' ) {
            warn "TODO: handle forensic reports\n";    ## no critic (Carp)
            $rep_type = 'forensic';
            next;
        }
        if ( $c_type eq 'message/feedback-report' ) {
            warn "TODO: handle forensic reports\n";    ## no critic (Carp)
            $rep_type = 'forensic';
            next;
        }

        my $filename = $part->filename // '';
        if ( my $format = _attachment_format( $c_type, $filename ) ) {
            $self->_start_report( \%from_subject );
            if ( $self->_receive_attachment( $part, $filename, $format ) ) {
                $rep_type = 'aggregate';

                # the Subject has one Report-ID; later reports use their XML's
                delete $from_subject{uuid};
            }
            next;
        }

        if ( $c_type eq 'multipart/alternative' ) {
        }
        elsif ( $c_type eq 'multipart/related' ) {
        }
        else {
            warn "Unknown message part $c_type\n";    ## no critic (Carp)
        }
    }
    return $rep_type;
}

sub _start_report( $self, $from_subject ) {
    $self->report->init();
    $self->{$_} = $from_subject->{$_} for qw/ _envelope_to _header_from /;
    $self->report->aggregate->metadata->uuid( $from_subject->{uuid} )
        if $from_subject->{uuid};
    return;
}

sub _attachment_format( $c_type, $filename ) {
    return 'zip'
        if $c_type eq 'application/zip'
        || $c_type eq 'application/x-zip-compressed';
    return 'gz' if $c_type eq 'application/gzip';

    # RFC 7489 7.2.1.1: an uncompressed report is sent as text/xml
    return 'xml' if $c_type eq 'text/xml' || $c_type eq 'application/xml';

    return 'gz'
        if $filename =~ /xml\.gz$/
        && ( $c_type eq 'application/octet-stream'
        || $c_type eq 'multipart/alternative' );
    return;
}

my %INFLATER = (
    gz  => [ 'IO::Uncompress::Gunzip', \$IO::Uncompress::Gunzip::GunzipError ],
    zip => [ 'IO::Uncompress::Unzip',  \$IO::Uncompress::Unzip::UnzipError ],
);
my $INFLATE_BLOCK           = 64 * 1024;
my $MAX_REPORT_SIZE_DEFAULT = 50 * 1024 * 1024;

sub max_report_size($self) {
    my $max = $self->config->{report_store}{max_report_size};
    return defined $max && $max =~ /\A[1-9][0-9]*\z/ ? $max : $MAX_REPORT_SIZE_DEFAULT;
}

# Inflate in bounded reads so a decompression bomb (CWE-409) is refused
# before its output is held in memory.
sub inflate( $self, $format, $compressed_ref ) {
    my ( $class, $error_ref )
        = @{ $INFLATER{$format} or croak "unknown format: $format" };
    my $z = $class->new($compressed_ref)
        or croak "$format decompress failed: $$error_ref";
    my $max = $self->max_report_size;

    my $out = '';
    while ( my $status = $z->read( $out, $INFLATE_BLOCK, length $out ) ) {
        croak "$format decompress failed: " . $z->error if $status < 0;
        croak "decompressed report exceeds max_report_size of $max bytes"
            if length $out > $max;
    }
    $z->close;
    return $out;
}

sub _receive_attachment( $self, $part, $filename, $format ) {
    my $received = 0;
    try {
        $self->get_submitter_from_filename($filename);
        my $xml = $part->body;
        $xml = $self->inflate( $format, \$xml ) if $INFLATER{$format};
        $self->handle_body($xml);
        $received = 1;
    }
    catch ($error) {
        warn "failure processing $filename: $error";
    }
    return $received;
}

sub get_submitter_from_filename( $self, $filename ) {
    return if $self->{_envelope_to};    # already parsed from Subject:

    # RFC 7489 7.2.1.1: receiver!policy-domain!begin!end[!unique-id].ext
    my ( $submitter_dom, $report_dom )
        = $filename =~ /\A([a-z0-9.-]+)!([a-z0-9.-]+)!\d+!\d+(?:[!.]|\z)/i or return;
    $self->{_header_from} ||= $report_dom;
    return $self->{_envelope_to} = $submitter_dom;
}

sub _email_domain( $self, $email ) {
    my ($domain) = $email =~ /\@([a-z0-9.-]+)/i or return;
    return lc $domain;
}

sub get_submitter_from_subject( $self, $subject ) {

    # The 2013 DMARC spec section 12.2.1 suggests that the header SHOULD conform
    # to a supplied ABNF. Rather than "require" such conformance, this method is
    # more concerned with reliably extracting the submitter domain. Quickly.
    $subject = lc Encode::decode( 'MIME-Header', $subject );
    $subject = substr( $subject, 8 ) if 'subject:' eq substr( $subject, 0, 8 );
    $subject =~ s/(?:report\sdomain|submitter|report-id)//gx;   # strip keywords
    $subject =~ s/\s+//g;                                       # remove white space
    my ( undef, $report_dom, $sub_dom, $report_id ) = split /:/, $subject;
    my $meta = $self->report->aggregate->metadata;

    if ( $report_id && !$meta->uuid ) {

        # remove <containment brackets> if present
        $report_id = substr( $report_id, 1 ) if '<' eq substr( $report_id, 0, 1 );
        chop $report_id if '>' eq substr( $report_id, -1, 1 );
        $meta->uuid($report_id);
    }
    $self->{_header_from} ||= $report_dom;
    return $self->{_envelope_to} = $sub_dom;
}

sub handle_body( $self, $body ) {

    print "handling decompressed body\n" if $self->{verbose};
    if ( $body =~ /xmlns=/ ) {

        # RFC 9990 defines xmlns="urn:ietf:params:xml:ns:dmarc-2.0" as the
        # official namespace. Strip it so un-namespaced XPath queries
        # (/feedback/...) continue to work with XML::LibXML.
        print "NOTICE: removing xmlns from XML document\n" if $self->{verbose};
        $body =~ s/\s+xmlns="[^"]*"//g;
    }

    # Reports come from strangers, and older XML::LibXML loaded external DTDs
    # and expanded entities by default, which reads local files into a report.
    my $dom = XML::LibXML->load_xml(
        string          => $body,
        no_network      => 1,
        load_ext_dtd    => 0,
        expand_entities => 0,
    );
    my $meta = $self->do_node_report_metadata( $dom->findnodes("/feedback/report_metadata") );

    # the reporter's own domain, when neither Subject nor filename named the receiver
    $self->{_envelope_to} ||= $self->_email_domain( $meta->email // '' );
    $self->do_node_policy_published(
        $dom->findnodes("/feedback/policy_published") );

    foreach my $record ( $dom->findnodes("/feedback/record") ) {
        $self->do_node_record($record);
    }

    return $self->report->save_aggregate();
}

sub report($self) {
    return $self->{report} if ref $self->{report};
    return $self->{report} = Mail::DMARC::Report->new();
}

sub do_node_report_metadata( $self, $node ) {

    foreach my $n (qw/ org_name email extra_contact_info /) {
        $self->report->aggregate->metadata->$n(
            $node->findnodes("./$n")->string_value );
    }

    my $rid = $node->findnodes("./report_id")->string_value;
    $rid = substr( $rid, 1 ) if '<' eq substr( $rid, 0, 1 );    # remove <
    chop $rid if '>' eq substr( $rid, -1, 1 );                  # remove >
    $self->report->aggregate->metadata->report_id($rid);

    if ( !$self->report->aggregate->metadata->uuid ) {
        $self->report->aggregate->metadata->uuid($rid);
    }

    foreach my $n (qw/ begin end /) {
        $self->report->aggregate->metadata->$n(
            $node->findnodes("./date_range/$n")->string_value );
    }

    foreach my $n ( $node->findnodes("./error") ) {
        $self->report->aggregate->metadata->error( $n->string_value );
    }
    return $self->report->aggregate->metadata;
}

sub do_node_policy_published( $self, $node ) {

    my $pol = Mail::DMARC::Policy->new();

    my %tag_for = ( testing => 't' );
    foreach my $n (qw/ domain adkim aspf p sp np t testing psd fo discovery_method /) {
        my $val = $node->findnodes("./$n")->string_value;
        $val =~ s/\s*//g;           # remove whitespace
        next if !length $val;       # fo=0 is a value, not an absent tag
        my $tag = $tag_for{$n} // $n;
        try { $pol->$tag($val) } catch ($e) { };    # ignore unknown/invalid tag values
    }

    $self->report->aggregate->policy_published($pol);
    return $pol;
}

sub do_node_record( $self, $node ) {

    my $rec = Mail::DMARC::Report::Aggregate::Record->new;
    $self->do_node_record_auth( \$rec, $node );

    foreach my $r (qw/ source_ip count /) {
        $rec->row->$r( $node->findnodes("./row/$r")->string_value );
    }

    # policy_evaluated
    foreach my $pe (qw/ disposition dkim spf /) {
        my $ResultType
            = $node->findnodes("./row/policy_evaluated/$pe")->string_value;
        if ( $pe eq 'disposition' ) {
            if ( $ResultType !~ /^(none|quarantine|reject)$/ ) {
                $ResultType = 'none';    # invalid DispositionType (Facebook)
            }
        }
        else {
            if ( $ResultType !~ /^(pass|fail)$/ ) {
                $ResultType = 'pass';    # invalid ResultType (also FaceBook)
            }
        }
        $rec->row->policy_evaluated->$pe($ResultType);
    }

    # reason
    $self->do_node_record_reason( \$rec, $node );

    # identifiers
    foreach my $i (qw/ envelope_to envelope_from header_from /) {
        $rec->identifiers->$i( $node->findnodes("./identifiers/$i")->string_value );
    }

    # for reports from junc.org with mis-labeled identifiers
    if ( !$rec->identifiers->header_from ) {
        $rec->identifiers->header_from(
            $node->findnodes("./identities/header_from")->string_value );
    }

    # last resort...
    if ( !$rec->identifiers->envelope_to ) {
        $rec->identifiers->envelope_to( $self->{_envelope_to} );
    }
    if ( !$rec->identifiers->header_from ) {
        $rec->identifiers->header_from( $self->{_header_from} );
    }

    print Data::Dumper::Dumper($rec) if $self->verbose;
    $self->report->aggregate->record($rec);
    return $rec;
}

sub do_node_record_auth( $self, $row, $node ) {

    my @spf = qw/ domain scope result /;

    foreach ( $node->findnodes("./auth_results/spf") ) {
        my %spf
            = map { $_ => $node->findnodes("./auth_results/spf/$_")->string_value }
            @spf;

        if ( $spf{scope} && !$self->is_valid_spf_scope( $spf{scope} ) ) {
            carp "invalid scope: $spf{scope}, ignoring";
            delete $spf{scope};
        }

        # this is for reports from ivenue.com with result=unknown
        if ( $spf{result} && !$self->is_valid_spf_result( $spf{result} ) ) {
            carp "invalid SPF result: $spf{result}, setting to temperror";
            $spf{result} = 'temperror';
        }
        $$row->auth_results->spf( \%spf );
    }

    my @dkim = qw/ domain selector result human_result /;
    foreach ( $node->findnodes("./auth_results/dkim") ) {
        my %dkim
            = map { $_ => $node->findnodes("./auth_results/dkim/$_")->string_value }
            @dkim;
        $$row->auth_results->dkim( \%dkim );
    }

    return;
}

sub do_node_record_reason( $self, $row, $node ) {

    #    my @types = qw/ forwarded sampled_out trusted_forwarder mailing_list
    #                    local_policy other /;

    foreach my $r ( $node->findnodes("./row/policy_evaluated/reason") ) {
        my $type    = $r->findnodes('./type')->string_value or next;
        my $comment = $r->findnodes('./comment')->string_value;
        $$row->row->policy_evaluated->reason(
            { type => $type, comment => $comment } );
    }
    return;
}

1;

__END__

=pod

=head1 NAME

Mail::DMARC::Report::Receive - process incoming DMARC reports

=head1 VERSION

version 2.20261225

=head1 DESCRIPTION

Receive DMARC reports and save them to the report store/database.

=head1 METHODS

=head2 from_imap, from_file, from_mbox

These methods are called by L<dmarc_receive> program, which has its own documentation and usage instructions.

C<from_file> accepts a file path and auto-detects the file type:

=over 4

=item * B<gzip> (magic bytes C<\x1f\x8b>) - decompresses with L<IO::Uncompress::Gunzip> and parses as XML

=item * B<zip> (magic bytes C<PK\x03\x04>) - decompresses with L<IO::Uncompress::Unzip> and parses as XML

=item * B<XML> (content starting with C<E<lt>>) - parses directly

=item * B<email message> - falls back to passing the file to from_email_simple

=back

C<from_imap> and C<from_mbox> create an Email::Simple object from each message and pass it to from_email_simple. C<from_mbox> reads an mboxrd file and returns the number of messages read. In an mboxo file, a body line written as ">From " loses its ">"; report attachments are encoded and have no such lines.

=head2 from_email_simple

Accepts an Email::Simple message object. Returns the type of DMARC report detected or undef if no DMARC report was detected.

When forensic reports are detected, no further processing is done.

When an aggregate report is detected, the report details are extracted from the message body as well as the Subject field/header and attachment metadata.

Parsing of the Subject and MIME metadata is necessary because the 2013 draft DMARC specification does not REQUIRE the envelope_to domain name to be included in the XML report. For example, the only way to B<know> that the email which generated this particular report was sent to hotmail.com is to extract the envelope_to domain from the message metadata (Org Name=Microsoft, hotmail.com is not in the XML). So far, every messsage I have seen has had the envelope_to domain in one location or the other.

The Subject is tried first, then an attachment or file name of the form C<receiver!policy-domain!begin!end[!unique-id].ext>. A name of any other form is ignored, and the domain of the reporter's C<report_metadata/email> is used instead.

To extract messages from the message body, the MIME attachments are decompressed and passed to L<handle_body>.

=head2 inflate

Decompresses a gzip (C<gz>) or zip (C<zip>) report, given a reference to its
bytes, and returns the XML. It croaks when the output would exceed
L</max_report_size>, before the whole report is held in memory.

=head2 max_report_size

The largest decompressed report, in bytes, set by C<max_report_size> in the
C<[report_store]> section of F<mail-dmarc.ini>. Defaults to 50MB.

=head2 handle_body

Accepts a XML message, parsing it with XML::LibXML and XPath expressions. The parsed data is stored in a L<Mail::DMARC::Report> object. When the parsing is complete, the report object is saved to the report store.

=head1 AUTHORS

=over 4

=item *

Matt Simerson <msimerson@cpan.org>

=item *

Davide Migliavacca <shari@cpan.org>

=item *

Marc Bradshaw <marc@marcbradshaw.net>

=back

=head1 COPYRIGHT AND LICENSE

This software is copyright (c) 2026 by Matt Simerson.

This is free software; you can redistribute it and/or modify it under
the same terms as the Perl 5 programming language system itself.

=cut
