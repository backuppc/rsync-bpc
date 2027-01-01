# TestRsyncBpc: make backups with rsync_bpc as BackupPC does it, without BackupPC
#
# The client and the pool are in a temporary directory.  The remote shell just starts rsync.  A small library that
# is loaded with LD_PRELOAD counts the steps that change something on the disk, and can interrupt rsync_bpc there.

package TestRsyncBpc;

use strict;
use warnings;

use Cwd qw( abs_path );
use Digest::MD5;
use File::Find;
use File::Path;
use File::Temp;
use FindBin;
use POSIX ();
use Test::More 0.96;
use Exporter;

our @ISA    = qw( Exporter );
our @EXPORT = qw( $Dir $Client $Pc $Steps $Limit writeFile run nums backup tree wrong client copy start );

my $RsyncBpc = abs_path($ENV{RSYNC_BPC} || "$FindBin::Bin/../rsync_bpc");
my($Rsync)   = grep { -x $_ } map {"$_/rsync"} split(/:/, $ENV{PATH});
my($CC)      = grep { -x $_ } map { ("$_/cc", "$_/gcc") } split(/:/, $ENV{PATH});

plan(skip_all => "rsync_bpc isn't built")       if ( !$RsyncBpc || !-x $RsyncBpc );
plan(skip_all => "rsync and cc are required")   if ( !$Rsync || !$CC );
plan(skip_all => "LD_PRELOAD isn't supported")  if ( $^O ne "linux" );

our $Dir    = File::Temp::tempdir("rsync_bpc.XXXXXX", TMPDIR => 1, CLEANUP => !$ENV{TEST_KEEP});
our $Client = "$Dir/client";
our $Pc     = "$Dir/pool/pc/h1";
start();

#
# Start without backups and with an empty client
#
sub start
{
    rmtree(["$Dir/pool", $Client]);
    mkpath([$Pc, $Client, "$Dir/pool/pool", "$Dir/pool/cpool"]);
}

sub writeFile
{
    my($path, $text, $mode) = @_;
    open(my $fh, ">", $path) or die("Can't write $path: $!\n");
    print($fh $text);
    close($fh) or die("Can't write $path: $!\n");
    chmod($mode, $path) if ( $mode );
}

writeFile("$Dir/rsh", "#!/bin/sh\nunset LD_PRELOAD\nshift\nexec sh -c \"\$*\"\n", 0755);
writeFile("$Dir/step.c", <<'EOF');
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/*
 * The generator and the receiver count in the same file.  Before step STEP_AT, the signal STEP_SIGNAL is sent to
 * the process group.  If it is 0, this step and all the following ones fail if they need an inode.  If it is -1,
 * just this step fails.
 */
static int step(const char *path, int needsInode)
{
    static int *count;
    int at = atoi(getenv("STEP_AT")), sig = atoi(getenv("STEP_SIGNAL")), now;

    if ( strncmp(path, getenv("STEP_DIR"), strlen(getenv("STEP_DIR"))) ) return 0;
    if ( !count ) {
        static int (*open_)(const char *, int, ...);
        open_ = dlsym(RTLD_NEXT, "open");
        count = mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE, MAP_SHARED, open_(getenv("STEP_COUNT"), O_RDWR), 0);
    }
    now = __sync_add_and_fetch(count, 1);
    if ( sig ) {
        if ( now != at ) return 0;
        if ( sig < 0 ) {
            errno = EIO;
            return -1;
        }
        kill(0, sig);
    } else if ( at && now >= at && needsInode ) {
        errno = ENOSPC;
        return -1;
    }
    return 0;
}

#define NEXT(name, args) static int (*next) args; if ( !next ) next = (int (*) args)dlsym(RTLD_NEXT, name)

int rename(const char *a, const char *b) { NEXT("rename", (const char*, const char*)); return step(b, 0) ? -1 : next(a, b); }
int link(const char *a, const char *b)   { NEXT("link",   (const char*, const char*)); return step(b, 0) ? -1 : next(a, b); }
int unlink(const char *a)                { NEXT("unlink", (const char*));              return step(a, 0) ? -1 : next(a); }
int rmdir(const char *a)                 { NEXT("rmdir",  (const char*));              return step(a, 0) ? -1 : next(a); }
int mkdir(const char *a, mode_t m)       { NEXT("mkdir",  (const char*, mode_t));      return step(a, 1) ? -1 : next(a, m); }
#define OPEN(name) int name(const char *a, int flags, ...) { \
    va_list ap; int mode; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap); \
    NEXT(#name, (const char*, int, ...)); \
    if ( (flags & O_CREAT) && access(a, F_OK) && step(a, 1) ) return -1; \
    return next(a, flags, mode); }
OPEN(open)
OPEN(open64)
EOF
plan(skip_all => "can't compile a library") if ( system("$CC -shared -fPIC -w -o $Dir/step.so $Dir/step.c -ldl") );

#
# Run rsync_bpc in its own process group.  If $step is set, it gets $signal there.  Returns the exit status, and
# the number of steps in $Steps.  With a limit, files can't be larger than this number of blocks.
#
our $Steps;
our $Limit;

sub run
{
    my($step, $signal, @args) = @_;

    writeFile("$Dir/count", pack("i", 0));
    defined(my $pid = fork()) or die("Can't fork: $!\n");
    if ( !$pid ) {
        POSIX::setsid();
        $ENV{LD_PRELOAD}  = "$Dir/step.so";
        $ENV{STEP_DIR}    = "$Dir/pool";
        $ENV{STEP_COUNT}  = "$Dir/count";
        $ENV{STEP_AT}     = $step;
        $ENV{STEP_SIGNAL} = $signal;
        open(STDOUT, ">", "$Dir/log");
        open(STDERR, ">&STDOUT");
        $SIG{XFSZ} = "IGNORE";
        exec($Limit ? ("sh", "-c", "ulimit -f $Limit; exec \"\$0\" \"\$@\"") : (), $RsyncBpc, "--bpc-top-dir", "$Dir/pool", "--bpc-host-name", "h1", "--bpc-share-name", "/",
            "--bpc-bkup-comp", 3, "--bpc-log-level", 1, "--bpc-attrib-new", "-e", "$Dir/rsh",
            "--rsync-path", $Rsync, "--recursive", "--super", "--numeric-ids", "--perms", "--times", "--links",
            "--hard-links", @args);
    }
    waitpid($pid, 0);
    my $status = $?;
    open(my $fh, "<:raw", "$Dir/count");
    CORE::read($fh, my $count, 4);
    $Steps = unpack("i", $count);
    return $status;
}

#
# The numbers in the pc directory; the last one is the newest backup, which contains all files
#
sub nums
{
    return sort { $a <=> $b } map { m{/(\d+)$} ? $1 : () } glob("$Pc/*");
}

my $Inode = 1;

#
# Make a backup.  The last one gets the next number, and the differences are stored in its previous directory.
#
sub backup
{
    my($step, $signal) = @_;
    my $last  = (nums())[-1];
    my $num   = defined($last) ? $last + 1 : 0;
    my @prev  = ("--bpc-bkup-prevnum", -1, "--bpc-bkup-prevcomp", -1);

    if ( defined($last) ) {
        rename("$Pc/$last", "$Pc/$num") or die("Can't rename $Pc/$last: $!\n");
        @prev = ("--bpc-bkup-prevnum", $last, "--bpc-bkup-prevcomp", 3);
    }
    mkpath("$Pc/$_/refCnt") foreach ( $num, defined($last) ? $last : () );
    $Inode += 1000;
    return run($step || 0, $signal || 0, "--bpc-bkup-num", $num, "--bpc-bkup-inode0", $Inode, @prev, "--delete", "--partial",
        "host:$Client/", "/");
}

#
# Contents of a directory: path => contents, and the names with the same inode
#
sub tree
{
    my($dir) = @_;
    my(%tree, %links);

    find({no_chdir => 1, wanted => sub {
        my @s    = lstat($_);
        my $name = substr($_, length($dir));
        $tree{$name} = -l _ ? "-> " . readlink($_) : -d _ ? "directory" : do {
            open(my $fh, "<:raw", $_) or die("Can't read $_: $!\n");
            local $/;
            push(@{$links{$s[1]}}, $name);
            Digest::MD5::md5_hex(<$fh>) . " $s[9]";
        };
    }}, $dir);
    foreach my $names ( values(%links) ) {
        $tree{$_} .= " = " . join(" ", sort(@$names)) foreach ( @$names );
    }
    return \%tree;
}

#
# Restore a backup, and compare it with the contents that it should have
#
sub wrong
{
    my($num, $expected) = @_;

    rmtree("$Dir/restore");
    mkdir("$Dir/restore");
    my $status = run(0, 0, "--bpc-bkup-num", $num, "--bpc-bkup-merge", join(",", map {"$_/3/4"} reverse(grep { $_ >= $num } nums())),
        "/", "host:$Dir/restore/");
    my $got = tree("$Dir/restore");
    my %all = (%$got, %$expected);
    return "restore: exit status $status" if ( $status );
    return grep { ($got->{$_} // "missing") ne ($expected->{$_} // "missing") } sort(keys(%all));
}

my $Time = 1600000000;

sub client
{
    my(%files) = @_;
    foreach my $name ( sort(keys(%files)) ) {
        my $path = "$Client/$name";
        (my $dir = $path) =~ s{/[^/]*$}{};
        mkpath($dir);
        unlink($path);
        if ( $files{$name} =~ /^= (.*)/ ) {
            link("$Client/$1", $path) or die("Can't link $path: $!\n");
        } else {
            writeFile($path, $files{$name});
            $Time += 10;
            utime($Time, $Time, $path);
        }
    }
}

sub copy
{
    my($from, $to) = @_;
    rmtree($to);
    system("cp", "-a", $from, $to) == 0 or die("Can't copy $from\n");
}

1;
