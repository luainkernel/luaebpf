# luaebpf

luaebpf compiles Lua to eBPF for [Lunatik](https://github.com/luainkernel/lunatik). A program file is a
Lua file whose functions become XDP or TC programs, which the kernel runs natively on each packet a
device receives or sends; they read the packet, keep state in maps the kernel's Lua scripts share, and
hand a packet to a kernel script when Lua is what it needs.

```Lua
local xdp    = require("bpf.xdp")
local action = require("linux.xdp").action

return xdp.program(function(ctx)
	local p = ctx:packet()
	if #p < 14 then
		return action.DROP
	end
	return action.PASS
end, {default = action.PASS})
```

```Shell
luaebpf -o runt.bpf.o runt.bpf.lua
sudo luaebpf run --dev=eth0 runt.bpf.o /sys/fs/bpf/runt
sudo luaebpf stop /sys/fs/bpf/runt
```

**Experimental.** The compiler, the modules a program file's body requires and the part of Lua it
compiles may change in a minor release.

`luaebpf`, which compiles a program file, runs and stops the program and reports its errors, needs no
Lunatik on the host; a program that hands packets to a kernel script is attached by `lunatik run --dev`,
a command of an installed Lunatik. `make` builds
luaebpf against libbpf, a Lunatik checkout with its `lua` and `luac` submodules, the one `LUNATIK`
names, `..` by default, where Lunatik mounts luaebpf at `luaebpf/`, and the build tree of the kernel it
compiles for, the running one's unless `MODULES_BUILD_PATH` names another. `sudo make install` puts the
compiler where the host's Lua finds it, and the command at `/usr/local/bin/luaebpf`:

```Shell
make LUNATIK=../lunatik
sudo make install
```

`make` runs the checkout's own `autogen`, which rewrites its list of the modules `lunatik` loads. A
checkout built with `CONFIG_LUNATIK_<NAME>=n` takes the same here, or that list names a module it did
not build.

[Compiling Lua to eBPF](doc/guide/08-luaebpf.md) is
the guide for the author of a program file, [Lua to eBPF by example](doc/guide/09-luaebpf-by-example.md)
lists what each construct compiles to, and the [design notes](doc/design/luaebpf/README.md) say how
the compiler is built. [AGENTS.md](AGENTS.md) holds the conventions for contributors.

luaebpf is dual-licensed under [MIT](LICENSE-MIT) or [GPL-2.0-only](LICENSE-GPL).
