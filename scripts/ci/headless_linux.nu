#!/usr/bin/env nu
# Unprivileged build/staging checks only. The argument-only smoke starts no service.
use stage_headless.nu [manifest stage]

export def validate_target [target: string] {
    if $target not-in [x86_64-unknown-linux-musl aarch64-unknown-linux-musl] {
        error make {msg: 'unsupported headless Linux target'}
    }
}

def checked [args: list<string>] {
    let result = (do { ^cargo ...$args } | complete)
    print -n $result.stdout
    print -e -n $result.stderr
    if $result.exit_code != 0 { error make {msg: $"cargo exited ($result.exit_code)"} }
}

# No inputs are supplied to the service binaries: they must reject arguments
# before opening sockets or reading operator configuration.
def smoke [dir: string, root: string] {
    let bin = ($dir | path join bin)
    let valid = (do { ^($bin | path join torii) validate ($root | path join examples gateway.toml) } | complete)
    if $valid.exit_code != 0 { error make {msg: $"torii validate failed: ($valid.stderr)"} }
    for name in [torii-lan-dhcp torii-wan-dhcp torii-status] {
        let result = (do { ^($bin | path join $name) } | complete)
        if $result.exit_code == 0 or not ($result.stderr | str contains $"usage: ($name)") {
            error make {msg: $"($name) argument check failed: ($result.stderr)"}
        }
    }
    print 'headless_native_argument_smoke=passed'
}

def main [target: string] {
    validate_target $target
    let root = ($env.CURRENT_FILE | path dirname | path join .. .. | path expand)
    cd $root
    for binary in (manifest).binaries {
        checked [+1.90.0 zigbuild --locked --release --target $target -p $binary.crate --bin $binary.bin]
    }
    let scratch = (^mktemp -d | str trim)
    let result = (try {
        let destination = ($scratch | path join bundle)
        stage $target ($root | path join target) $destination
        for binary in (manifest).binaries {
            let description = (^file -b ($destination | path join bin $binary.bin))
            let arch = if $target == 'x86_64-unknown-linux-musl' { 'x86-64' } else { 'ARM aarch64' }
            if not ($description | str contains 'ELF 64-bit') or not ($description | str contains $arch) {
                error make {msg: $"incorrect binary architecture for ($binary.bin): ($description)"}
            }
        }
        if $target == 'x86_64-unknown-linux-musl' and ((^uname -m | str trim) == 'x86_64') {
            smoke $destination $root
        }
        print $"headless_staging=passed target=($target)"
        null
    } catch {|err| $err })
    rm -rf $scratch
    if $result != null { error make $result }
}
