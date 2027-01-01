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

def run-lab [fixture: string, torii: string] {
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
    checked [chmod '0755' $fixture_path $torii_path] | ignore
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
    } catch {|err| {ok: false, error: $err.msg} })

    mut failures = []
    for user in ($created_users | reverse) {
        let removed = (probe [userdel ($user)])
        if $removed.code != 0 { $failures = ($failures | append $"cannot delete user ($user): ($removed.stderr)") }
    }
    if $created_group {
        let removed = (probe [groupdel $names.group])
        if $removed.code != 0 { $failures = ($failures | append $"cannot delete group ($names.group): ($removed.stderr)") }
    }
    let rm_error = (try { rm -rf $scratch; '' } catch {|err| $err.msg })
    if $rm_error != '' { $failures = ($failures | append $rm_error) }
    if ($failures | is-not-empty) { error make {msg: $"cleanup failed: ($failures | str join '; '); lab error: ($result.error)"} }
    if not $result.ok { error make {msg: $result.error} }
    print 'status_handoff_lab=passed'
}

def main [--inside, --fixture: string, --torii: string] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        require ($fixture != null and $torii != null) 'requires prebuilt fixture and publisher binaries'
        run-lab $fixture $torii
    } else {
        # Builds only: no user, group, UID or permission is touched here.
        ^cargo build --locked -p torii --example status_handoff_fixture --bin torii
        require ((^which runuser | complete).exit_code == 0) 'runuser is required on the disposable runner'
        let fixture = ($root | path join target debug examples status_handoff_fixture)
        let torii = ($root | path join target debug torii)
        require (($fixture | path exists) and ($torii | path exists)) 'the fixture or publisher binary is missing'
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside --fixture $fixture --torii $torii
    }
}
