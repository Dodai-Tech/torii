#!/usr/bin/env nu
# Unprivileged controller verification. The tests bind loopback only.

def checked [args: list<string>] {
    let result = (do { ^cargo ...$args } | complete)
    print -n $result.stdout
    print -e -n $result.stderr
    if $result.exit_code != 0 { error make {msg: $"cargo failed with exit code ($result.exit_code)"} }
}

def main [mode: string, target?: string] {
    match $mode {
        "test" => {
            if $target != null { error make {msg: "test mode takes no target"} }
            checked [+1.90.0 test --locked -p torii-controller --all-targets]
            print 'controller_linux_tests=passed'
        }
        "musl" => {
            if $target not-in ["x86_64-unknown-linux-musl" "aarch64-unknown-linux-musl"] {
                error make {msg: "unsupported controller build target"}
            }
            checked [+1.90.0 zigbuild --locked --release -p torii-controller --bin torii-status --target $target]
            let binary = ($env.CURRENT_FILE | path dirname | path join .. .. target $target release torii-status | path expand)
            if not ($binary | path exists) { error make {msg: "controller binary missing"} }
            print $"controller_musl_build=passed target=($target)"
        }
        _ => { error make {msg: "expected test or musl"} }
    }
}
