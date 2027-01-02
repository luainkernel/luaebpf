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
| `src/` | the compiler, `luaebpf`, a package of the CLI's Lua: `init.lua` is its module, `proto.lua` and `undump.lua` read the chunk `lunatic` writes, `emit/` lowers it, a module per construct, `btf.lua`, `elf.lua` and `writer.lua` write the object, `runner.lua` runs and stops one with no Lunatik, `links.lua` attaches the programs of a loaded one to a device, puts a run on more devices or takes it off some, gives links new programs and detaches them, `pins.lua` names the pins of a loaded one's maps under a root, keeps the ones the root pins as a new object loads and pins the rest, `errors.lua` reads the errors a running program counted, `refusal.lua` raises what a step of `links.lua`, `pins.lua`, `errors.lua` or `runner.lua` refuses and has the public call answer nil and the message |
| `bin/` | the command, `luaebpf`, over the library |
| `lib/` | the modules a program file's body requires to declare what the object carries, `bpf.xdp`, `bpf.tc`, `bpf.scx`, `bpf.map` and `bpf.vmlinux`; one named as a kernel module of Lunatik is that module's compile-time twin |
| `src/loader.c` | `luaebpf.loader`, the C module over libbpf that loads an object over the maps it is given, links a loaded program to a device, pins a map and opens a pinned link or map |
| `src/bytecode.c` | the program `make` runs, as `lunatic` is built, to print the tables of the kernel's Lua bytecode the compiler reads |
| `tests/` | the compiler's suite: a KTAP case per `.sh`, the program files and the host Lua it compiles and runs, and the kernel scripts it calls, each case described in `tests/README.md` |
| `doc/guide/` | the guide's two pages of the compiler, which luaebpf's own site builds |
| `doc/design/luaebpf/` | the compiler's design notes |
| `lua/`, `luac/` | the forks of Lua (luainkernel/lua) and of luac (luainkernel/luac), submodules: a commit of luaebpf compiles for the Lua they name |
| `crater/` | what luaebpf shares with Lunatik (luainkernel/crater), a submodule |
| `harness/` | the harness luaebpf shares with Lunatik (luainkernel/harness), mounted as a submodule |
| `.agents/rules/` | luaebpf's own rules for a kind of file |
| `.agents/harness.conf` | what the shared scripts of `harness/` read of this tree |
| `.claude/` | Claude Code's wiring of the guards, the checks, the skills, the agents and the rules, with no logic of its own |
| `.github/` | the CI workflows |

## Build, install, test

    make
    sudo make install tests_install # luaebpf and its suite
    sudo make uninstall tests_uninstall
    make clean

`make` builds from `lua/`, `luac/` and `crater/`, for the kernel whose build tree is
`MODULES_BUILD_PATH`. Where Lunatik mounts luaebpf, `LUNATIC_LUA`, `LUNATIC_LUAC` and `CRATER` name
Lunatik's, and luaebpf's own can stay empty.

The whole suite (`tests/README.md`) takes Lunatik's `make install`, which installs the luaebpf it
mounts, before this tree's, then:

    bash harness/tools/lunatik-host sudo bash /usr/local/share/luaebpf/tests/run.sh

An install by either project changes what the other's suite measures: the `host-cycle` skill,
"One cycle at a time".

A constant the compiler needs enters crater's `generator/specs.lua`, and luaebpf with a move of the mount.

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

luaebpf offers a program file Lunatik's own API: where a script of Lunatik has a call for a need, a program
writes the same one, `linux.time(clock.MONOTONIC)` for the clock, from a compile-time twin under `lib/`, and
the compiler refuses at its line what of that call it cannot compile. luaebpf gives a name of its own only to
what Lunatik has no name for.
