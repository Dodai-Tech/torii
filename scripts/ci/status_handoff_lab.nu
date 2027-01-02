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

# ── Fixture-only mTLS material and a bounded HTTPS probe ─────────────────────
# The service keeps mandatory mutual TLS, so the lab mints its own throwaway
# authority and leaves every certificate file in a reader-owned 0700 directory.
# Nothing here is a credential for any real endpoint.
def leaf [directory: string, name: string, extensions: string] {
    let key = ($directory | path join $"($name).key")
    let csr = ($directory | path join $"($name).csr")
    let cert = ($directory | path join $"($name).pem")
    let ext = ($directory | path join $"($name).ext")
    $extensions | save --force --raw $ext
    checked [openssl req -newkey rsa:2048 -nodes -subj $"/CN=($name)" -keyout $key -out $csr] | ignore
    # The serial file belongs in the certificate directory, never the checkout.
    checked [openssl x509 -req -in $csr -CA ($directory | path join ca.pem) -CAkey ($directory | path join ca.key) -CAcreateserial -CAserial ($directory | path join ca.srl) -days 1 -extfile $ext -out $cert] | ignore
    checked [openssl x509 -in $cert -outform DER -out ($directory | path join $"($name).der")] | ignore
    checked [openssl pkcs8 -topk8 -nocrypt -in $key -outform DER -out ($directory | path join $"($name).key.der")] | ignore
    {cert: ($directory | path join $"($name).der"), key: ($directory | path join $"($name).key.der"), pem: $cert, pem_key: $key}
}

def make-certs [directory: string] {
    # Each flag is one string: a bare `a,b` list element would split on the comma.
    checked [
        openssl req -x509 -newkey rsa:2048 -nodes -days 1
        "-subj" "/CN=torii-handoff-lab-ca"
        "-addext" "basicConstraints=critical,CA:TRUE"
        "-addext" "keyUsage=critical,keyCertSign,digitalSignature"
        "-keyout" ($directory | path join ca.key)
        "-out" ($directory | path join ca.pem)
    ] | ignore
    checked [openssl x509 -in ($directory | path join ca.pem) -outform DER -out ($directory | path join ca.der)] | ignore
    {
        ca: ($directory | path join ca.der)
        ca_pem: ($directory | path join ca.pem)
        server: (leaf $directory server "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
        client: (leaf $directory client "extendedKeyUsage=clientAuth\n")
    }
}

# Status line and body of one HTTP/1.1 response; a handshake failure has neither.
def http-parts [text: string] {
    let lines = ($text | lines)
    let status = ($lines | where {|line| $line =~ '^HTTP/1\.[01] [0-9]{3}' } | first | default '')
    if ($status | is-empty) {
        return {status: '', body: ''}
    }
    let blank = ($lines | enumerate | where {|line| ($line.item | str trim) == '' } | get -o index.0)
    let body = if $blank == null { '' } else { $lines | skip ($blank + 1) | str join '' }
    {status: ($status | str trim), body: $body}
}

def mtls-get [port: int, material: record, with_client: bool] {
    let request = "GET /v1/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    let result = if $with_client {
        ($request | ^openssl s_client -quiet -ign_eof -connect $"127.0.0.1:($port)" -verify_hostname localhost -CAfile $material.ca_pem -cert $material.client.pem -key $material.client.pem_key | complete)
    } else {
        ($request | ^openssl s_client -quiet -ign_eof -connect $"127.0.0.1:($port)" -verify_hostname localhost -CAfile $material.ca_pem | complete)
    }
    http-parts $result.stdout
}

def service-config [port: int, material: record, snapshot: string] {
    $"listen = '127.0.0.1:($port)'\nmax_workers = 2\nserver_cert_der = '($material.server.cert)'\nserver_key_pkcs8_der = '($material.server.key)'\nclient_ca_der = ['($material.ca)']\nsnapshot_protobuf = '($snapshot)'\nsnapshot_max_age_secs = 30\n"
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

def run-lab [fixture: string, torii: string, status: string] {
    let status_path = $status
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

        # ── The real foreground service, as the separate reader identity ─────
        # Not a model: `torii-status --sigterm` under the reader UID, loopback
        # only, with mandatory fixture mTLS and the snapshot published above.
        let service = ($scratch | path join service)
        checked [mkdir $service] | ignore
        checked [chown $"($names.reader):($reader_primary)" $service] | ignore
        checked [chmod '0700' $service] | ignore
        let material = (make-certs $service)
        # The throwaway authority's files, including the server key, belong to the
        # reader alone: fixture-only material in a 0700 directory.
        checked [chown -R $"($names.reader):($reader_primary)" $service] | ignore
        let port = (random int 42000..52000)
        let status_config = ($service | path join status.toml)
        (service-config $port $material $handoff_file) | save --force --raw $status_config
        let now_ms = (((date now | format date '%s') | into int) * 1000)
        let publish_at = {|observed: int|
            as-user $names.publisher [ $fixture_path publish-handoff-descriptor $descriptor $handoff_file ($UID_PUBLISHER | into string) ($GID_HANDOFF | into string) ($observed | into string) ]
        }
        let fresh = (do $publish_at $now_ms)
        require ($fresh.code == 0) $"the service snapshot could not be published: ($fresh.stderr)"
        let status_log = ($service | path join status.log)
        let job = (job spawn {
            ^setpriv --reuid ($UID_READER | into string) --regid ($reader_primary | into string) --init-groups $status_path --sigterm $status_config out+err> $status_log
        })

        mut served = {status: '', body: ''}
        mut listening = false
        for _ in 0..99 {
            $served = (mtls-get $port $material true)
            if ($served.status | str contains ' 200') { $listening = true; break }
            sleep 100ms
        }
        if not $listening {
            let tail = if ($status_log | path exists) {
                (open --raw $status_log | str substring 0..600)
            } else {
                'the service wrote no log'
            }
            error make {msg: $"the reader-UID service never served a valid snapshot: ($served.status); ($tail)"}
        }
        require (($served.body | str length) > 0) 'the served snapshot body is empty'
        print 'status_handoff_lab_service_start=passed'

        # The mandatory client certificate is still required, and the service
        # re-reads the file: a stale observation becomes 503, not old data.
        let anonymous = (mtls-get $port $material false)
        require (not ($anonymous.status | str contains ' 200')) 'the service answered without a client certificate'
        print 'status_handoff_lab_service_requires_client_cert=passed'

        let stale = (do $publish_at ($now_ms - 3_600_000))
        require ($stale.code == 0) $"the stale snapshot could not be published: ($stale.stderr)"
        let stale_response = (mtls-get $port $material true)
        require ($stale_response.status | str contains ' 503') $"a stale snapshot was not refused: ($stale_response.status)"
        print 'status_handoff_lab_service_stale=passed'

        let replaced = (do $publish_at $now_ms)
        require ($replaced.code == 0) $"the replacement snapshot could not be published: ($replaced.stderr)"
        let refreshed = (mtls-get $port $material true)
        require ($refreshed.status | str contains ' 200') $"the service did not recover after republication: ($refreshed.status)"
        print 'status_handoff_lab_service_refresh=passed'

        # Closed stdin does not stop the opt-in mode; SIGTERM does, and the
        # process exits on its own within the fixture bound.
        let found = (checked [pgrep -u ($UID_READER | into string) -f 'torii-status'])
        let pid = ($found.stdout | str trim | lines | first | default '')
        require ($pid =~ '^[0-9]+$') 'the reader-UID service PID was not found'
        checked [kill -TERM $pid] | ignore
        mut stopped = false
        for _ in 0..99 {
            if (probe [kill -0 $pid]).code != 0 { $stopped = true; break }
            sleep 100ms
        }
        require $stopped 'SIGTERM did not stop the reader-UID service within the fixture bound'
        print 'status_handoff_lab_service_sigterm=passed'
        try { job kill $job } catch { }

        {ok: true, error: ''}
    } catch {|err| {ok: false, error: $err.msg} })

    mut failures = []
    # A spawned service still holds the reader UID: kill only these fixtures'
    # processes before deleting the identities the lab created.
    for id in [$UID_PUBLISHER $UID_READER $UID_OUTSIDER] {
        let killed = (probe [pkill -KILL -u ($id | into string)])
        # 1 means no such process remained, which is the ordinary case.
        if $killed.code not-in [0 1] { $failures = ($failures | append $"cannot kill processes of uid ($id): ($killed.stderr)") }
    }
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

def main [--inside, --fixture: string, --torii: string, --status: string] {
    require (($nu.os-info.name == 'linux') and ($env.GITHUB_ACTIONS? == 'true') and ($env.RUNNER_ENVIRONMENT? == 'github-hosted') and ($env.GITHUB_EVENT_NAME? == 'workflow_dispatch')) 'requires a manually dispatched disposable GitHub Linux VM'
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    if $inside {
        require ((^id -u | str trim) == '0') 'requires root inside disposable VM'
        require ($fixture != null and $torii != null and $status != null) 'requires prebuilt fixture, publisher and service binaries'
        run-lab $fixture $torii $status
    } else {
        # Builds and unit tests only: no user, group, UID or permission is
        # touched here. The module tests are Linux-only, so this is where they
        # actually run rather than being cross-compiled.
        ^cargo test --locked -p torii --lib status_handoff_publish -- --nocapture
        ^cargo build --locked -p torii --example status_handoff_fixture --bin torii
        ^cargo build --locked -p torii-controller --bin torii-status
        # setfacl measures the ACL refusal; without it the lab says so instead.
        ^sudo -n apt-get update -qq
        ^sudo -n apt-get install -y -qq acl
        require ((^which runuser | complete).exit_code == 0) 'runuser is required on the disposable runner'
        let fixture = ($root | path join target debug examples status_handoff_fixture)
        let torii = ($root | path join target debug torii)
        let status = ($root | path join target debug torii-status)
        require (($fixture | path exists) and ($torii | path exists) and ($status | path exists)) 'a fixture, publisher or service binary is missing'
        ^sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,GITHUB_EVENT_NAME $nu.current-exe $env.CURRENT_FILE --inside --fixture $fixture --torii $torii --status $status
    }
}
