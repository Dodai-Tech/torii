#!/usr/bin/env nu
use std/assert
use runner.nu *
use ../ci/stage_headless.nu [manifest stage]
use ../project.nu [BINS release_matrix gitea_targets]

def "test headless: manifest tracks workspace binary targets" [] {
    let m = (manifest)
    assert equal $m.schema 1
    assert equal $m.targets [x86_64-unknown-linux-musl aarch64-unknown-linux-musl]
    let root = ($env.CURRENT_FILE | path dirname | path join ../..)
    let pkgs = (do { cd $root; ^cargo metadata --offline --locked --no-deps --format-version 1 } | from json | get packages)
    for b in $m.binaries {
        let p = $pkgs | where name == $b.crate
        assert equal ($p | length) 1
        assert ($b.bin in ($p.0.targets | where {|t| 'bin' in $t.kind } | get name))
    }
    assert equal ($m.binaries | get bin) [torii torii-lan-dhcp torii-wan-dhcp torii-status]
    assert equal (gitea_targets musl) $m.targets
    let github_linux = (release_matrix musl | where {|row| $row.target in $m.targets } | get target)
    assert equal $github_linux $m.targets
    assert equal ($BINS | get bin) [torii]
}

def "test headless: offline stage and failures do not clobber" [] {
    let dir = (mktemp -d)
    let target = 'x86_64-unknown-linux-musl'
    let src = ($dir | path join source $target release)
    let out = ($dir | path join output)
    try {
        mkdir $src
        'torii' | save ($src | path join torii)
        'dhcp' | save ($src | path join torii-lan-dhcp)
        assert error { stage $target ($dir | path join source) $out }
        assert not ($out | path exists)
        ln -s missing ($src | path join torii-status)
        assert error { stage $target ($dir | path join source) $out }
        assert not ($out | path exists)
        rm ($src | path join torii-status)
        'status' | save ($src | path join torii-status)
        assert error { stage $target ($dir | path join source) $out }
        assert not ($out | path exists)
        'wan' | save ($src | path join torii-wan-dhcp)
        assert error { stage 'x86_64-pc-windows-msvc' ($dir | path join source) $out }
        let dangling = ($dir | path join dangling)
        ln -s missing $dangling
        assert error { stage $target ($dir | path join source) $dangling }
        stage $target ($dir | path join source) $out
        assert equal (open --raw ($out | path join bin torii-status) | str trim) 'status'
        assert equal (open --raw ($out | path join bin torii-wan-dhcp) | str trim) 'wan'
        assert equal ((open ($out | path join manifest.toml)).schema) 1
        assert equal ((open ($out | path join supervision.toml)).schema) 1
        assert (($out | path join README.md) | path exists)
        assert error { stage $target ($dir | path join source) $out }
        assert equal (open --raw ($out | path join bin torii) | str trim) 'torii'
    } catch {|err| rm -rf $dir; error make $err }
    rm -rf $dir
}

def main [] { run-tests }
