#!/usr/bin/env nu
# ── Torii · separate-UID status snapshot handoff (disposable Linux) ─────────
#
# Manually dispatched, disposable GitHub-hosted Linux evidence only.
#
# Fixture only. The unchanged `torii status-publish` runs in the negative phase
# so the lab observes the current private-directory contract; a fixture writer
# models a proposed group-readable replacement so a distinct reader UID can be
# measured. No production publisher, unit, ACL, UID or permission on a real
# host is created, changed or recommended here.

const UID_PUBLISHER = 60001
const UID_READER = 60002
const UID_OUTSIDER = 60003
const GID_HANDOFF = 60010

# How far before "now" the staleness phase publishes its refused observation.
# The smoke advertises its own max age to the service; this margin must exceed
# that age, which the static tests check against the Rust constant rather than
# trusting these two files to stay in step by luck.
export const STALE_MARGIN_MS = 900_000

def require [condition: bool, message: string] {
    if not $condition { error make {msg: $message} }
}

def checked [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    if $r.exit_code != 0 {
        error make {msg: $"command failed: ($command | str join ' ')\n($r.stderr)"}
    }
    {stdout: $r.stdout, stderr: $r.stderr}
}

def probe [command: list<string>] {
    let r = (do { run-external $command.0 ...($command | skip 1) } | complete)
    {stdout: $r.stdout, stderr: $r.stderr, code: $r.exit_code}
}

def as-user [user: string, command: list<string>] {
    probe (["runuser" "-u" $user "--"] ++ $command)
}

# A Nushell error is not always a string: a command killed by a signal carries a
# record whose `msg` may not convert. Reporting must never replace the original
# failure, so every part is read defensively and an unprintable value still
# yields text.
export def describe-error [subject: string, error] {
    let kind = (try { $error.kind | into string } catch { '' })
    let code = (try { $error.exit_code | into string } catch { '' })
    let message = (try { $error.msg | into string } catch { '' })
    let whole = (try { $error | into string } catch { 'unprintable error' })
    let detail = (if ($message | str trim | is-empty) { $whole } else { $message })
    let status = (if ($code | str trim | is-empty) { '' } else { $"exit ($code)" })
    [$subject $kind $status $detail] | where {|part| ($part | str trim | is-not-empty) } | str join ': '
}

# The primary failure is reported first and always survives a cleanup failure;
# cleanup diagnostics are appended, never substituted.
export def compose-failure [primary, cleanup: list<string>] {
    # The empty subject keeps an empty error empty, so cleanup is not prefixed
    # with a blank "lab error".
    let detail = (describe-error '' $primary)
    let has_primary = (not ($detail | str trim | is-empty))
    let described = $"lab error: ($detail)"
    if ($cleanup | is-empty) {
        if $has_primary { $described } else { 'lab error: no failure recorded' }
    } else if $has_primary {
        $"($described); cleanup also failed: ($cleanup | str join '; ')"
    } else {
        $"cleanup failed: ($cleanup | str join '; ')"
    }
}

# The fixed evidence matrix. Modes are octal digits as `stat` prints them; the
# observed file mode is what the fixture writer must produce, including the
# masked group-write bit a default umask removes.
export def cases [] {
    [
        {name: "group_handoff", dir_mode: "750", observed_file_mode: "640"}
        {name: "owner_only_file", dir_mode: "750", observed_file_mode: "600"}
        {name: "private_directory", dir_mode: "700", observed_file_mode: "640"}
        {name: "world_readable", dir_mode: "755", observed_file_mode: "644"}
        {name: "group_writable_directory", dir_mode: "770", observed_file_mode: "640"}
    ]
}

# Exactly three octal digits, as `stat -c %a` prints a permission mode.
export def octal-mode [text: string] {
    if ($text !~ '^[0-7]{3}$') { error make {msg: $"not a three-digit octal mode: ($text)"} }
    $text | into int --radix 8
}

# Mode-only prediction. The reader is in the file's group and is not its owner;
# the outsider is in neither. A directory needs search, a file read.
export def access [dir_mode: string, file_mode: string] {
    let dir = (octal-mode $dir_mode)
    let file = (octal-mode $file_mode)
    {
        group_read: ((($dir bit-and 0o010) != 0) and (($file bit-and 0o040) != 0))
        other_read: ((($dir bit-and 0o001) != 0) and (($file bit-and 0o004) != 0))
        write: (($dir bit-and 0o022) != 0)
    }
}

# One fixed report line per fixture run; anything else is a lab failure.
export def parse-report [text: string] {
    let lines = ($text | str trim | lines)
    if ($lines | length) != 1 { error make {msg: "expected exactly one report line"} }
    let tokens = ($lines.0 | split row ' ')
    if ($tokens | first) != 'status_handoff_fixture' {
        error make {msg: $"unexpected report prefix: ($lines.0)"}
    }
    let op = ($tokens | get -o 1 | default '')
    if ($op !~ '^op=[a-z-]+$') { error make {msg: $"unexpected operation token: ($op)"} }
    let outcome = ($tokens | get -o 2 | default '')
    if $outcome not-in ['ok' 'denied'] { error make {msg: $"unexpected outcome token: ($outcome)"} }
    mut fields = {}
    let rest = ($tokens | skip 3)
    for index in 0..<($rest | length) {
        let token = ($rest | get $index)
        let parts = ($token | split row '=')
        if ($parts | length) != 2 or ($parts | get 0 | str trim | is-empty) or ($parts | get 1 | str trim | is-empty) {
            error make {msg: $"unexpected field token: ($token)"}
        }
        if ($parts | get 0) in ($fields | columns) {
            error make {msg: $"duplicate field: ($parts | get 0)"}
        }
        # The free-form message runs to the end of the line; no other field may.
        if ($parts | get 0) == 'message' {
            let message = (($rest | skip $index) | str join ' ' | str substring 8..)
            $fields = ($fields | insert message $message)
            break
        }
        $fields = ($fields | insert ($parts | get 0) ($parts | get 1))
    }
    {op: ($op | str substring 3..), denied: ($outcome == 'denied'), fields: $fields}
}

# The reader-identity service smoke prints one line of `key=value` fields after
# a fixed outcome token. Every field is a single token, so a free-form message
# cannot hide a missing or duplicated field.
export def parse-smoke [text: string] {
    let lines = ($text | str trim | lines)
    if ($lines | length) != 1 { error make {msg: "expected exactly one smoke line"} }
    let tokens = ($lines.0 | split row ' ')
    if ($tokens | first) not-in ['status_reader_smoke=passed' 'status_reader_smoke=failed'] {
        error make {msg: $"unexpected smoke prefix: ($lines.0)"}
    }
    mut fields = {}
    for token in ($tokens | skip 1) {
        let parts = ($token | split row '=')
        if ($parts | length) != 2 or ($parts | get 0 | str trim | is-empty) or ($parts | get 1 | str trim | is-empty) {
            error make {msg: $"unexpected smoke field: ($token)"}
        }
        if ($parts | get 0) in ($fields | columns) {
            error make {msg: $"duplicate smoke field: ($parts | get 0)"}
        }
        $fields = ($fields | insert ($parts | get 0) ($parts | get 1))
    }
    {passed: (($tokens | first) == 'status_reader_smoke=passed'), fields: $fields}
}

# Exactly one runnable case may be group-readable without write or world
# access; the lab refuses a matrix that recommends a broadening.
export def accepted-cases [] {
    cases
    | where {|case|
        let predicted = (access $case.dir_mode $case.observed_file_mode)
        $predicted.group_read and (not $predicted.other_read) and (not $predicted.write)
    }
    | get name
}

def stat-mode [path: string] {
    (checked [stat -c %a $path]).stdout | str trim
}

def same-mode [left: string, right: string] {
    (octal-mode $left) == (octal-mode $right)
}

# Whole milliseconds since the epoch, for fixture observation times only.
export def now-ms [] {
    ((date now | into int) / 1_000_000) | into int
}

def run-lab [fixture: string, torii: string, status: string, smoke: string] {
    let scratch = ((checked [mktemp -d /tmp/torii-handoff.XXXXXXXX]).stdout | str trim)
    require (($scratch | path exists) and ($scratch | path type) == 'dir') "unexpected scratch directory"
    # A private temporary directory is not traversable by the fixture users.
    checked [chmod '0755' $scratch] | ignore
    let tag = (random uuid | str substring 0..5 | str replace --all '-' '')
    let names = {
        group: $"torii-hl-($tag)-handoff"
        publisher: $"torii-hp-($tag)-publisher"
        reader: $"torii-hp-($tag)-status"
        outsider: $"torii-hp-($tag)-other"
    }
    let binaries = ($scratch | path join bin)
    checked [mkdir $binaries] | ignore
    let fixture_path = ($binaries | path join status_handoff_fixture)
    let torii_path = ($binaries | path join torii)
    cp $fixture $fixture_path
    cp $torii $torii_path
    let status_path = ($binaries | path join torii-status)
    let smoke_path = ($binaries | path join status_reader_smoke)
    cp $status $status_path
    cp $smoke $smoke_path
    checked [chmod '0755' $fixture_path $torii_path $status_path $smoke_path] | ignore
    let config = ($binaries | path join gateway.toml)
    cp ($env.CURRENT_FILE | path dirname | path join .. .. examples gateway.toml) $config
    checked [chmod '0644' $config] | ignore

    mut created_users = []
    mut created_group = false
    let result = (try {
        # Fixed identities must be free: refuse before creating anything.
        for id in [[kind value]; ["passwd" $UID_PUBLISHER] ["passwd" $UID_READER] ["passwd" $UID_OUTSIDER] ["group" $GID_HANDOFF]] {
            require ((probe [getent $id.kind ($id.value | into string)]).code != 0) $"fixed ($id.kind) id ($id.value) is already in use"
        }
        checked [groupadd -g ($GID_HANDOFF | into string) $names.group] | ignore
        $created_group = true
        # The publisher's primary group is the handoff group; the reader and the
        # outsider keep their own primary group.
        checked [useradd -u ($UID_PUBLISHER | into string) -g ($GID_HANDOFF | into string) -M -d /tmp -s /usr/sbin/nologin $names.publisher] | ignore
        $created_users = ($created_users | append $names.publisher)
        checked [useradd -u ($UID_READER | into string) -U -M -d /tmp -s /usr/sbin/nologin $names.reader] | ignore
        $created_users = ($created_users | append $names.reader)
        checked [usermod -aG ($GID_HANDOFF | into string) $names.reader] | ignore
        checked [useradd -u ($UID_OUTSIDER | into string) -U -M -d /tmp -s /usr/sbin/nologin $names.outsider] | ignore
        $created_users = ($created_users | append $names.outsider)

        let publisher_groups = ((checked [id -G $names.publisher]).stdout | str trim | split row ' ' | into int)
        let reader_groups = ((checked [id -G $names.reader]).stdout | str trim | split row ' ' | into int)
        let outsider_groups = ((checked [id -G $names.outsider]).stdout | str trim | split row ' ' | into int)
        let reader_primary = ((checked [id -g $names.reader]).stdout | str trim | into int)
        require ($GID_HANDOFF in $publisher_groups) "the publisher is not in the handoff group"
        require ($GID_HANDOFF in $reader_groups) "the reader is not in the handoff group"
        require ($reader_primary != $GID_HANDOFF) "the reader keeps its own primary group"
        require ($GID_HANDOFF not-in $outsider_groups) "the outsider is in the handoff group"
        print 'status_handoff_lab_identities=passed'

        let file_name = 'status.pb'
        for case in (cases) {
            let directory = ($scratch | path join $case.name)
            checked [mkdir $directory] | ignore
            checked [chown $"($names.publisher):($names.group)" $directory] | ignore
            checked [chmod $"0($case.dir_mode)" $directory] | ignore
            let file = ($directory | path join $file_name)
            # The fixture writer only ever models the proposed handoff; the real
            # publisher is exercised separately below.
            let written = (as-user $names.publisher [ $fixture_path publish-handoff $directory $file $case.observed_file_mode ])
            require ($written.code == 0) $"($case.name): the fixture writer failed: ($written.stderr)"
            let report = (parse-report $written.stdout)
            require (not $report.denied) $"($case.name): the fixture writer reported a denial"
            require (same-mode (stat-mode $directory) $case.dir_mode) $"($case.name): the directory mode changed"
            require (same-mode (stat-mode $file) $case.observed_file_mode) $"($case.name): the writer produced mode (stat-mode $file), not ($case.observed_file_mode)"

            let predicted = (access (stat-mode $directory) (stat-mode $file))
            let reader = (as-user $names.reader [ $fixture_path read $file ])
            let outsider = (as-user $names.outsider [ $fixture_path read $file ])
            require (($reader.code == 0) == $predicted.group_read) $"($case.name): reader access ($reader.code) disagrees with the group bits"
            require (($outsider.code == 0) == $predicted.other_read) $"($case.name): outsider access ($outsider.code) disagrees with the other bits"
            if $reader.code == 0 {
                let read_report = (parse-report $reader.stdout)
                require (($read_report.fields | get -o id) == 'fixture') $"($case.name): the reader decoded a different identity"
                require (($read_report.fields | get -o observed) == '1700000000000') $"($case.name): the reader decoded a different observation"
                require (($read_report.fields | get -o bytes) == ($report.fields | get -o bytes)) $"($case.name): the reader saw a different length"
            } else {
                let denied = (parse-report $reader.stderr)
                require ($denied.denied and (($denied.fields | get -o kind) == 'PermissionDenied')) $"($case.name): the reader failed for another reason: ($reader.stderr)"
            }
            print $"status_handoff_lab_case_($case.name)=passed"
        }

        let accepted = (accepted-cases)
        require ($accepted == ['group_handoff']) $"the matrix has ($accepted | str join ',') as the accepted handoff"
        print 'status_handoff_lab_matrix=passed'

        # Least privilege: the accepted reader reads but cannot add, replace or chmod.
        let handoff = ($scratch | path join group_handoff | path join $file_name)
        let before = (as-user $names.reader [ $fixture_path read $handoff ])
        require ($before.code == 0) "the accepted handoff is not readable by the reader"
        let escape = (as-user $names.reader [ $fixture_path probe-write ($scratch | path join group_handoff) $handoff ])
        require ($escape.code == 0) $"the reader escaped write denial: ($escape.stderr)"
        let escape_report = (parse-report $escape.stdout)
        for field in [create replace chmod] {
            require (($escape_report.fields | get -o $field) == 'denied') $"the reader was not denied ($field)"
        }
        let after = (as-user $names.reader [ $fixture_path read $handoff ])
        require ($after.stdout == $before.stdout) "the snapshot changed after the reader probes"
        print 'status_handoff_lab_least_privilege=passed'

        # Inert child supervision as the separate reader UID: spawn its own
        # immediate children, require a bounded readiness report that proves
        # closed stdin, signal by recorded identity only, reap, and prove a
        # same-executable decoy survived. Nothing is matched or killed by name
        # and no process group is signalled.
        let supervisor = ($scratch | path join supervisor)
        checked [mkdir $supervisor] | ignore
        checked [chown $"($names.reader):($reader_primary)" $supervisor] | ignore
        checked [chmod '0700' $supervisor] | ignore
        let supervised = (as-user $names.reader [ $fixture_path supervise-inert $supervisor 5000 5000 ])
        require ($supervised.code == 0) $"the inert supervisor failed: ($supervised.stderr)"
        let supervised_report = (parse-report $supervised.stdout)
        for expected in [children=2 stdin=eof identity=verified primary=signalled decoy=intact reaped=2] {
            let pair = ($expected | split row '=')
            require (($supervised_report.fields | get -o ($pair | get 0)) == ($pair | get 1)) $"the supervisor reported ($expected) as ($supervised_report.fields | get -o ($pair | get 0))"
        }
        # Both readiness reports stayed; the fixture renamed no temporary file
        # away and left no orphan behind in its own directory.
        require ((ls -a $supervisor | length) == 2) $"the supervision directory holds (ls -a $supervisor | get name | str join ', ')"
        print 'status_handoff_lab_supervision=passed'

        # The real descriptor-backed prototype, not the mode-matrix model: it
        # publishes exactly one shape (directory 0750, file 0640) from a
        # verified descriptor and never calls chmod or chown.
        let reader_primary = ((checked [id -g $names.reader]).stdout | str trim)
        let publish_descriptor = {|directory: string, file: string|
            as-user $names.publisher [ $fixture_path publish-handoff-descriptor $directory $file ($UID_PUBLISHER | into string) ($GID_HANDOFF | into string) ]
        }
        let descriptor = ($scratch | path join descriptor)
        checked [mkdir $descriptor] | ignore
        checked [chown $"($names.publisher):($names.group)" $descriptor] | ignore
        checked [chmod '0750' $descriptor] | ignore
        let handoff_file = ($descriptor | path join $file_name)
        let first = (do $publish_descriptor $descriptor $handoff_file)
        require ($first.code == 0) $"the descriptor publisher failed: ($first.stderr)"
        require (same-mode (stat-mode $descriptor) '750') 'the descriptor publisher changed the directory mode'
        require (same-mode (stat-mode $handoff_file) '640') $"the descriptor publisher produced mode (stat-mode $handoff_file)"
        let ownership = ((checked [stat -c '%u %g' $handoff_file]).stdout | str trim)
        require ($ownership == $"($UID_PUBLISHER) ($GID_HANDOFF)") $"the snapshot ownership is ($ownership), not the configured identity"
        let handed = (as-user $names.reader [ $fixture_path read $handoff_file ])
        require ($handed.code == 0) $"the reader cannot read the descriptor handoff: ($handed.stderr)"
        require (((parse-report $handed.stdout).fields | get -o id) == 'fixture') 'the reader decoded a different identity'
        let outsider_handed = (as-user $names.outsider [ $fixture_path read $handoff_file ])
        require ($outsider_handed.code != 0) 'the outsider read the descriptor handoff'
        let descriptor_probe = (as-user $names.reader [ $fixture_path probe-write $descriptor $handoff_file ])
        require ($descriptor_probe.code == 0) $"the reader escaped write denial: ($descriptor_probe.stderr)"
        require ((ls -a $descriptor | length) == 1) $"the descriptor directory has leftovers: (ls -a $descriptor | get name | str join ', ')"
        print 'status_handoff_lab_descriptor_handoff=passed'

        # Access must survive the atomic replacement, not just the old inode.
        let inode_before = ((checked [stat -c %i $handoff_file]).stdout | str trim)
        let second = (do $publish_descriptor $descriptor $handoff_file)
        require ($second.code == 0) $"the second publication failed: ($second.stderr)"
        let inode_after = ((checked [stat -c %i $handoff_file]).stdout | str trim)
        require ($inode_before != $inode_after) 'the prototype did not replace the snapshot inode'
        require (same-mode (stat-mode $handoff_file) '640') 'the replacement mode is not 0640'
        let reread = (as-user $names.reader [ $fixture_path read $handoff_file ])
        require ($reread.code == 0) $"the reader lost access after the atomic replacement: ($reread.stderr)"
        print 'status_handoff_lab_descriptor_replacement=passed'

        # Refusals: the prototype must never broaden, guess or follow a link.
        let refused_mode = ($scratch | path join descriptor-mode)
        checked [mkdir $refused_mode] | ignore
        checked [chown $"($names.publisher):($names.group)" $refused_mode] | ignore
        checked [chmod '0755' $refused_mode] | ignore
        let refused = (do $publish_descriptor $refused_mode ($refused_mode | path join $file_name))
        require ($refused.code != 0) 'the prototype accepted a world-readable directory'
        require (($refused.stderr | str contains 'mode must be exactly 0750')) $"the prototype refused for another reason: ($refused.stderr)"
        require (not (($refused_mode | path join $file_name) | path exists)) 'the refused prototype still wrote a snapshot'
        print 'status_handoff_lab_descriptor_refuses_mode=passed'

        let wrong_group = ($scratch | path join descriptor-identity)
        checked [mkdir $wrong_group] | ignore
        checked [chown $"($names.publisher):($reader_primary)" $wrong_group] | ignore
        checked [chmod '0750' $wrong_group] | ignore
        let refused_identity = (do $publish_descriptor $wrong_group ($wrong_group | path join $file_name))
        require ($refused_identity.code != 0) 'the prototype accepted a directory owned by another group'
        require (($refused_identity.stderr | str contains 'owner or group does not match')) $"the prototype refused for another reason: ($refused_identity.stderr)"
        require (not (($wrong_group | path join $file_name) | path exists)) 'the refused prototype still wrote a snapshot'
        print 'status_handoff_lab_descriptor_refuses_identity=passed'

        # A restrictive umask makes the created mode 0600: refuse rather than chmod.
        let umasked_dir = ($scratch | path join descriptor-umask)
        checked [mkdir $umasked_dir] | ignore
        checked [chown $"($names.publisher):($names.group)" $umasked_dir] | ignore
        checked [chmod '0750' $umasked_dir] | ignore
        let umasked_file = ($umasked_dir | path join $file_name)
        let umask_script = $"umask 077; exec ($fixture_path) publish-handoff-descriptor ($umasked_dir) ($umasked_file) ($UID_PUBLISHER) ($GID_HANDOFF)"
        let umasked = (as-user $names.publisher [ sh -c $umask_script ])
        require ($umasked.code != 0) 'the prototype accepted an umask-restricted file mode'
        require (($umasked.stderr | str contains 'not exactly 0640')) $"the prototype refused for another reason: ($umasked.stderr)"
        require (not ($umasked_file | path exists)) 'the refused umask case still wrote a snapshot'
        require ((ls -a $umasked_dir | length) == 0) $"a temporary file survived the umask refusal: (ls -a $umasked_dir | get name | str join ', ')"
        print 'status_handoff_lab_descriptor_refuses_umask=passed'

        # The configured final component is opened with O_NOFOLLOW, so a symlink
        # is a refusal and never a redirect.
        let linked_target = ($scratch | path join descriptor-target)
        checked [mkdir $linked_target] | ignore
        checked [chown $"($names.publisher):($names.group)" $linked_target] | ignore
        checked [chmod '0750' $linked_target] | ignore
        let linked = ($scratch | path join descriptor-link)
        checked [ln -s $linked_target $linked] | ignore
        let followed = (do $publish_descriptor $linked ($linked_target | path join $file_name))
        require ($followed.code != 0) 'the prototype followed a symlinked directory'
        require (not (($linked_target | path join $file_name) | path exists)) 'the refused prototype wrote through the symlink'
        print 'status_handoff_lab_descriptor_refuses_symlink=passed'

        # An inherited ACL changes effective access, so any extended attribute
        # is a refusal. Report honestly when the filesystem here has no ACLs.
        let acl_dir = ($scratch | path join descriptor-acl)
        checked [mkdir $acl_dir] | ignore
        checked [chown $"($names.publisher):($names.group)" $acl_dir] | ignore
        checked [chmod '0750' $acl_dir] | ignore
        let applied = (probe [setfacl -m $"g:($GID_HANDOFF):rx" $acl_dir])
        if $applied.code != 0 {
            print 'status_handoff_lab_descriptor_acl=unavailable'
        } else {
            let entries = (checked [getfacl -p $acl_dir]).stdout
            require ($entries | str contains $names.group) 'the ACL was not applied to the directory'
            let refused_acl = (do $publish_descriptor $acl_dir ($acl_dir | path join $file_name))
            require ($refused_acl.code != 0) 'the prototype ignored an ACL on the directory'
            require (($refused_acl.stderr | str contains 'extended attributes')) $"the prototype refused for another reason: ($refused_acl.stderr)"
            require (not (($acl_dir | path join $file_name) | path exists)) 'the refused ACL case still wrote a snapshot'
            print 'status_handoff_lab_descriptor_acl=passed'
        }

        # The real service under the reader identity. The example generates
        # fixture-only certificates, writes a fresh snapshot and a config into
        # the directory the reader owns, spawns `torii-status --sigterm` as its
        # immediate child with stdin closed, waits for a bounded readiness line,
        # performs exactly one mutual-TLS GET, then SIGTERMs and reaps only that
        # recorded child. No service manager, unit or host change is involved.
        let served = ($scratch | path join served)
        checked [mkdir $served] | ignore
        checked [chown $"($names.reader):($reader_primary)" $served] | ignore
        checked [chmod '0700' $served] | ignore
        let smoke_result = (as-user $names.reader [ $smoke_path $served $status_path ])
        require ($smoke_result.code == 0) $"the reader-identity service smoke failed: ($smoke_result.stderr)"
        let smoke_report = (parse-smoke ($smoke_result.stdout | lines | last))
        require ($smoke_report.passed) $"the smoke reported no success: ($smoke_result.stdout)"
        for expected in [readiness=observed status=200 stdin=closed sigterm=clean] {
            let pair = ($expected | split row '=')
            require (($smoke_report.fields | get -o ($pair | get 0)) == ($pair | get 1)) $"the service smoke reported ($expected) as ($smoke_report.fields | get -o ($pair | get 0))"
        }
        require (($smoke_report.fields | get -o gateway) == 'reader-smoke') "the served snapshot is not the fresh fixture snapshot"
        let reader_uid = ((checked [id -u $names.reader]).stdout | str trim)
        require (($smoke_report.fields | get -o uid) == $reader_uid and $reader_uid != '0') "the service did not run as the configured reader"
        print 'status_handoff_lab_reader_mtls=passed'

        # Publisher-owned snapshot served by the real service, then refreshed
        # after the publisher replaces it. The service never writes the
        # snapshot; the marker file proves the first response completed before
        # the replacement, so a single process must observe both observations.
        let service_dir = ($scratch | path join service-handoff)
        checked [mkdir $service_dir] | ignore
        checked [chown $"($names.publisher):($names.group)" $service_dir] | ignore
        checked [chmod '0750' $service_dir] | ignore
        let service_file = ($service_dir | path join $file_name)
        let labelled = {|directory: string, file: string, id: string|
            as-user $names.publisher [ $fixture_path publish-handoff-descriptor $directory $file ($UID_PUBLISHER | into string) ($GID_HANDOFF | into string) $id now ]
        }
        let first_published = (do $labelled $service_dir $service_file 'handoff-a')
        require ($first_published.code == 0) $"the first service publication failed: ($first_published.stderr)"
        require (((parse-report $first_published.stdout).fields | get -o id) == 'handoff-a') 'the first publication reported another identity'
        let work = ($scratch | path join service-reader)
        checked [mkdir $work] | ignore
        checked [chown $"($names.reader):($reader_primary)" $work] | ignore
        checked [chmod '0700' $work] | ignore
        let marker = ($work | path join first-response)
        let smoke_out = ($work | path join smoke.out)
        let smoke_err = ($work | path join smoke.err)
        let job = (job spawn {
            ^runuser -u $names.reader -- $smoke_path --handoff $work $service_file $marker 'handoff-b' $status_path out> $smoke_out err> $smoke_err
        })
        mut waited = 0
        while (($marker | path exists) == false) and ($waited < 300) {
            sleep 100ms
            $waited = $waited + 1
        }
        require ($marker | path exists) $"the reader service never served the first response: (try { open --raw $smoke_err } catch { 'no diagnostics' })"
        let second_published = (do $labelled $service_dir $service_file 'handoff-b')
        require ($second_published.code == 0) $"the replacement publication failed: ($second_published.stderr)"
        mut finished = 0
        while ((job list | length) > 0) and ($finished < 400) {
            sleep 100ms
            $finished = $finished + 1
        }
        if (job list | length) > 0 {
            job kill $job
            error make {msg: "the reader service did not finish after the replacement"}
        }
        let handoff_report = if ($smoke_out | path exists) {
            parse-smoke (open --raw $smoke_out)
        } else {
            error make {msg: "the reader service wrote no report"}
        }
        require ($handoff_report.passed) $"the handoff smoke reported no success: (try { open --raw $smoke_err } catch { 'no diagnostics' })"
        for expected in [mode=handoff first=handoff-a refreshed=handoff-b readiness=observed status=200 stdin=closed sigterm=clean] {
            let pair = ($expected | split row '=')
            require (($handoff_report.fields | get -o ($pair | get 0)) == ($pair | get 1)) $"the handoff smoke reported ($expected) as ($handoff_report.fields | get -o ($pair | get 0))"
        }
        require (($handoff_report.fields | get -o uid) == $reader_uid) 'the handoff service did not run as the configured reader'
        require (($handoff_report.fields | get -o snapshot_uid) == ($UID_PUBLISHER | into string)) 'the served snapshot was not owned by the publisher'
        require (same-mode (stat-mode $service_file) '640') 'the replacement did not keep the least-privilege file mode'
        require (((checked [stat -c %u $marker]).stdout | str trim) == $reader_uid) 'the marker was not written by the reader identity'
        require ((ls -a $service_dir | length) == 1) $"the service wrote into the publisher directory: (ls -a $service_dir | get name | str join ', ')"
        require ((($handoff_report.fields | get -o first) != ($handoff_report.fields | get -o refreshed))) 'the two responses were the same observation'
        print 'status_handoff_lab_service_handoff=passed'

        # Staleness across the same UID boundary: a valid publisher-owned
        # snapshot is served, an atomically replaced *stale* one is refused with
        # an empty body rather than the old bytes, and a fresh replacement is
        # served again by the same process. The observation times are chosen by
        # the publisher, so this does not depend on how long the run waits.
        let stale_dir = ($scratch | path join service-stale)
        checked [mkdir $stale_dir] | ignore
        checked [chown $"($names.publisher):($names.group)" $stale_dir] | ignore
        checked [chmod '0750' $stale_dir] | ignore
        let stale_file = ($stale_dir | path join $file_name)
        let publish_at = {|id: string, observed: string|
            as-user $names.publisher [ $fixture_path publish-handoff-descriptor $stale_dir $stale_file ($UID_PUBLISHER | into string) ($GID_HANDOFF | into string) $id $observed ]
        }
        let stale_first = (do $publish_at 'stale-a' 'now')
        require ($stale_first.code == 0) $"the first stale-phase publication failed: ($stale_first.stderr)"
        let stale_work = ($scratch | path join stale-reader)
        checked [mkdir $stale_work] | ignore
        checked [chown $"($names.reader):($reader_primary)" $stale_work] | ignore
        checked [chmod '0700' $stale_work] | ignore
        let first_marker = ($stale_work | path join first-response)
        let second_marker = ($stale_work | path join stale-observed)
        let stale_out = ($stale_work | path join smoke.out)
        let stale_err = ($stale_work | path join smoke.err)
        let stale_job = (job spawn {
            ^runuser -u $names.reader -- $smoke_path --stale $stale_work $stale_file $first_marker $second_marker $status_path out> $stale_out err> $stale_err
        })
        mut first_waited = 0
        while (($first_marker | path exists) == false) and ($first_waited < 300) {
            sleep 100ms
            $first_waited = $first_waited + 1
        }
        require ($first_marker | path exists) $"the staleness service never served the first response: (try { open --raw $stale_err } catch { 'no diagnostics' })"
        # Older than the max age the smoke advertises to the service.
        let stale_observed = ((now-ms) - $STALE_MARGIN_MS | into string)
        let stale_published = (do $publish_at 'stale-b' $stale_observed)
        require ($stale_published.code == 0) $"the stale replacement failed: ($stale_published.stderr)"
        mut second_waited = 0
        while (($second_marker | path exists) == false) and ($second_waited < 300) {
            sleep 100ms
            $second_waited = $second_waited + 1
        }
        require ($second_marker | path exists) $"the reader service never observed the stale refusal: (try { open --raw $stale_err } catch { 'no diagnostics' })"
        let fresh_published = (do $publish_at 'stale-c' 'now')
        require ($fresh_published.code == 0) $"the recovery publication failed: ($fresh_published.stderr)"
        mut stale_finished = 0
        while ((job list | length) > 0) and ($stale_finished < 400) {
            sleep 100ms
            $stale_finished = $stale_finished + 1
        }
        if (job list | length) > 0 {
            job kill $stale_job
            error make {msg: "the staleness service did not finish after the recovery"}
        }
        let stale_report = if ($stale_out | path exists) {
            parse-smoke (open --raw $stale_out)
        } else {
            error make {msg: "the staleness service wrote no report"}
        }
        require ($stale_report.passed) $"the staleness smoke reported no success: (try { open --raw $stale_err } catch { 'no diagnostics' })"
        for expected in [mode=staleness first=stale-a stale=stale-b stale_status=503 stale_bytes=0 fresh=stale-c readiness=observed status=200 stdin=closed sigterm=clean] {
            let pair = ($expected | split row '=')
            require (($stale_report.fields | get -o ($pair | get 0)) == ($pair | get 1)) $"the staleness smoke reported ($expected) as ($stale_report.fields | get -o ($pair | get 0))"
        }
        require (($stale_report.fields | get -o uid) == $reader_uid) 'the staleness service did not run as the configured reader'
        require (($stale_report.fields | get -o snapshot_uid) == ($UID_PUBLISHER | into string)) 'the served stale-phase snapshot was not owned by the publisher'
        require (((checked [stat -c %u $second_marker]).stdout | str trim) == $reader_uid) 'the staleness marker was not written by the reader identity'
        require ((ls -a $stale_dir | length) == 1) $"the service wrote into the stale publisher directory: (ls -a $stale_dir | get name | str join ', ')"
        print 'status_handoff_lab_service_stale=passed'

        # Negative: the unchanged publisher, whose contract requires privacy.
        let private = ($scratch | path join publisher-private)
        checked [mkdir $private] | ignore
        checked [chown $"($names.publisher):($names.group)" $private] | ignore
        checked [chmod '0700' $private] | ignore
        let published = (as-user $names.publisher [ $torii_path status-publish $config gateway-1 ($private | path join $file_name) ])
        require ($published.code == 0) $"the publisher failed in a private directory: ($published.stderr)"
        require (same-mode (stat-mode $private) '700') "the publisher's directory is not private"
        require (same-mode (stat-mode ($private | path join $file_name)) '600') "the publisher's snapshot is not owner-only"
        let reader_private = (as-user $names.reader [ $fixture_path read ($private | path join $file_name) ])
        require ($reader_private.code != 0) "the current publisher's snapshot is readable by the separate UID"
        let denied = (parse-report $reader_private.stderr)
        require ($denied.denied and (($denied.fields | get -o kind) == 'PermissionDenied')) $"the private snapshot failed for another reason: ($reader_private.stderr)"
        print 'status_handoff_lab_publisher_private=passed'

        # The same publisher must refuse a group-readable directory: a
        # group-readable replacement is not reachable without changing it.
        let grouped = ($scratch | path join publisher-group)
        checked [mkdir $grouped] | ignore
        checked [chown $"($names.publisher):($names.group)" $grouped] | ignore
        checked [chmod '0750' $grouped] | ignore
        let refused = (as-user $names.publisher [ $torii_path status-publish $config gateway-1 ($grouped | path join $file_name) ])
        require ($refused.code != 0) "the publisher accepted a group-readable directory"
        require ($refused.stderr | str contains 'snapshot directory must be private') $"the publisher refused for another reason: ($refused.stderr)"
        require (not (($grouped | path join $file_name) | path exists)) "the refused publisher still wrote a snapshot"
        print 'status_handoff_lab_publisher_refuses_group=passed'

        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err} })

    mut failures = []
    for user in ($created_users | reverse) {
        let removed = (probe [userdel ($user)])
        if $removed.code != 0 { $failures = ($failures | append $"cannot delete user ($user): ($removed.stderr)") }
    }
    if $created_group {
        let removed = (probe [groupdel $names.group])
        if $removed.code != 0 { $failures = ($failures | append $"cannot delete group ($names.group): ($removed.stderr)") }
    }
    let rm_error = (try { rm -rf $scratch; '' } catch {|err| describe-error 'cannot remove the scratch directory' $err })
    if $rm_error != '' { $failures = ($failures | append $rm_error) }
    # The primary failure is reported first and is never replaced by cleanup.
    let description = (compose-failure $result.error $failures)
    if not $result.ok { error make {msg: $description} }
    if ($failures | is-not-empty) { error make {msg: $description} }
    print 'status_handoff_lab=passed'
}

def main [--inside, --fixture: string, --torii: string, --status: string, --smoke: string] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        require ($fixture != null and $torii != null and $status != null and $smoke != null) 'requires prebuilt fixture, publisher, service and smoke binaries'
        run-lab $fixture $torii $status $smoke
    } else {
        # Builds and unit tests only: no user, group, UID or permission is
        # touched here. The module tests are Linux-only, so this is where they
        # actually run rather than being cross-compiled.
        ^cargo test --locked -p torii --lib status_handoff_publish -- --nocapture
        # The inert-supervision helper is Linux-only, so its bounded negative
        # paths (identity reuse, readiness deadline, reaping deadline) run here
        # instead of being cross-compiled elsewhere.
        ^cargo test --locked -p torii --example status_handoff_fixture -- --nocapture
        ^cargo build --locked -p torii --example status_handoff_fixture --bin torii
        # The reader-identity service smoke and the real service it spawns.
        ^cargo build --locked -p torii-controller --example status_reader_smoke --bin torii-status
        # setfacl measures the ACL refusal; without it the lab says so instead.
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq acl
        require ((^which runuser | complete).exit_code == 0) 'runuser is required on the disposable runner'
        let fixture = ($root | path join target debug examples status_handoff_fixture)
        let torii = ($root | path join target debug torii)
        let status = ($root | path join target debug torii-status)
        let smoke = ($root | path join target debug examples status_reader_smoke)
        for path in [$fixture $torii $status $smoke] {
            require ($path | path exists) $"($path) is missing"
        }
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside --fixture $fixture --torii $torii --status $status --smoke $smoke
    }
}
