# Working on luaebpf

This file holds what speaks of luaebpf alone, under the section names of `harness/AGENTS.md`, which
binds here as this file does: the harness luaebpf shares with Lunatik, mounted at `harness/` with its
rules, skills and checks. An issue or a pull request named by its number alone, #N, is this
repository's; one of Lunatik's is `luainkernel/lunatik#N`, as the history taken from Lunatik names
them.

luaebpf compiles Lua to eBPF for Lunatik: a program file, Lua whose functions become eBPF programs, is
compiled on the host into a BPF object that `luaebpf run` attaches to a device, or Lunatik's
`lunatik run --dev` where it calls the kernel Lua scripts Lunatik runs.

## Layout

| Path | What lives there |
|------|------------------|
| `init.lua` and the modules beside it | the compiler, `luaebpf`, a package of the CLI's Lua: `proto.lua` and `undump.lua` read the chunk `lunatic` writes, `emit/` lowers it, a module per construct, `btf.lua`, `elf.lua` and `writer.lua` write the object, `runner.lua` runs and stops one with no Lunatik, `links.lua` attaches the programs of a loaded one to a device, gives links new programs and detaches a link by its pin, `pins.lua` names the pins of a loaded one's maps under a root, keeps the ones the root pins as a new object loads and pins the rest, `errors.lua` reads the errors a running program counted |
| `bin/` | the command, `luaebpf`, over the library |
| `lib/` | the modules a program file's body requires to declare what the object carries, `bpf.xdp`, `bpf.tc`, `bpf.scx`, `bpf.map` and `bpf.vmlinux`; one named as a kernel module of Lunatik is that module's compile-time twin |
| `loader.c` | `luaebpf.loader`, the C module over libbpf that loads an object over the maps it is given, links a loaded program to a device, pins a map and opens a pinned link or map |
| `bytecode.c` | the program `make` runs, as `lunatic` is built, to print the tables of the kernel's Lua bytecode the compiler reads |
| `tests/` | the compiler's suite: a KTAP case per `.sh`, the program files and the host Lua it compiles and runs, and the kernel scripts it calls, each case described in `tests/README.md` |
| `doc/guide/` | the guide's two pages of the compiler, which Lunatik's site builds |
| `doc/design/luaebpf/` | the compiler's design notes |
| `harness/` | the harness luaebpf shares with Lunatik (luainkernel/harness), mounted as a submodule |
| `.agents/rules/` | luaebpf's own rules for a kind of file |
| `.agents/harness.conf` | what the shared scripts of `harness/` read of this tree |
| `.claude/` | Claude Code's wiring of the guards, the checks, the skills, the agents and the rules, with no logic of its own |
| `.github/` | the CI workflows |

## Build, install, test

    make LUNATIK=<a Lunatik checkout>    # .. by default
    sudo make install tests_install LUNATIK=<the same> # luaebpf and its suite
    sudo make uninstall tests_uninstall
    make clean

`make` builds the loader against libbpf and the bytecode tables, both over the `lua/` of the Lunatik
checkout `LUNATIK` names, `..` by default, which is Lunatik's root where it mounts luaebpf at
`luaebpf/` (luainkernel/lunatik#2598); the kernel's table takes that checkout's `lunatik_conf.h` too,
and the flags Lunatik's Makefile builds `lunatic` with. It copies into `standalone/` what that
checkout's `autogen` and `bin/lunatic` targets build, from its `luac/` and the kernel's build tree,
`MODULES_BUILD_PATH`, with `class` and `struct`. `sudo make install` puts the compiler under the host's
`LUA_PATH` as `luaebpf/`, `standalone/` in it, the loader under `LUA_CPATH` as `luaebpf/loader.so`, and
`bin/luaebpf` in `/usr/local/bin`.

`sudo make tests_install` puts the cases of `tests/`, their program files, their host Lua and the
`tests/lib.sh` of the checkout `LUNATIK` names, which every case sources, under
`/usr/local/share/luaebpf/tests`, and the kernel scripts they call under
`/lib/modules/lua/tests_luaebpf`, a root whose name does not begin with `luaebpf`, which `init.lua`'s
searcher claims through the host's `package.path`. A case whose program calls a runtime skips where
Lunatik is not installed, so luaebpf's whole suite takes Lunatik's `make install` before this tree's
`make` and install, then:

    bash harness/tools/lunatik-host sudo bash /usr/local/share/luaebpf/tests/run.sh

The cases of `lunatik run --dev`, `lunatik stop` and `lunatik unload` stay in Lunatik's
`tests/luaebpf/`, beside the commands they test, and the examples in Lunatik's `examples/`.

The compiler needs no installed Lunatik: `standalone.lua` alone names the copies that stand in for one,
`lunatic`, `lunatik.class`, `lunatik.config` and the kernel scripts, and goes with them once what the two
projects share has a repository of its own (#218). A constant the compiler needs enters Lunatik's
`autogen/specs.lua` through a pull request of Lunatik.

luaebpf's build, install and suite run on the shared host as the `host-cycle` skill says
(`harness/.agents/skills/host-cycle/SKILL.md`), one cycle at a time under `harness/tools/lunatik-host`.
What is installed under `/lib/modules/lua` is shared with Lunatik's own cycles: an install of either
changes what the other's suite measures.

### Checks

luaebpf has no checks of its own: the shared ones run from `harness/tools/checks/`, reading this tree
through `.agents/harness.conf`. Lunatik's own read Lunatik's tree, where a change of luaebpf is a move
of the mount and none of its files.

## Releases

A release is a tag of this repository, `v0.1` the first, and names the Lunatik release or commit it
needs. Lunatik carries it at the commit its mount pins, gathered per Lunatik release.

## Deciding what to change

A need of luaebpf is read in its consumers: the `examples/` of Lunatik and the clones
`LUNATIK_CONSUMERS` lists.
