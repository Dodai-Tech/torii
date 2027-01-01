#!/usr/bin/env nu
# Opt-in developer staging only. Never installs, starts or publishes services.
use supervision_contract.nu [contract validate]

export def manifest [] {
    open ($env.CURRENT_FILE | path dirname | path join .. .. packaging headless manifest.toml)
}

# Validate every input before creating the destination. Paths and files must be
# trusted; this is a build helper, not a race-free privileged installer.
export def stage [target: string, source_root: string, destination: string] {
    let manifest = (manifest)
    validate (contract)
    if $manifest.schema != 1 or $target not-in $manifest.targets {
        error make {msg: "unsupported headless manifest or target"}
    }
    if ($destination | path type) != null {
        error make {msg: "destination already exists; choose a fresh path"}
    }
    let source = ($source_root | path join $target release)
    let names = ($manifest.binaries | get bin)
    if ($names | uniq | length) != ($names | length) {
        error make {msg: "duplicate headless binary"}
    }
    for bin in $names {
        if not ($bin =~ '^torii(-[a-z]+)*$') or (($source | path join $bin | path type) != 'file') {
            error make {msg: $"missing or unsafe release binary: ($bin)"}
        }
    }
    mkdir $destination
    mkdir ($destination | path join bin)
    for bin in $names { cp ($source | path join $bin) ($destination | path join bin $bin) }
    let readme = ($env.CURRENT_FILE | path dirname | path join .. .. packaging headless README.md)
    cp $readme ($destination | path join README.md)
    cp ($env.CURRENT_FILE | path dirname | path join .. .. packaging headless manifest.toml) ($destination | path join manifest.toml)
    cp ($env.CURRENT_FILE | path dirname | path join .. .. packaging headless supervision.toml) ($destination | path join supervision.toml)
}

def main [target: string, --source-root: string = "target", --out: string] {
    stage $target $source_root $out
    print $"Staged offline headless bundle for ($target) at ($out); nothing was installed or started."
}
