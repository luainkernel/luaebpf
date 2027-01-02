# The Lua to eBPF compiler

How `luaebpf` takes a program file to a program attached to a device, for whoever changes the
compiler. What the author of a program file reads is the guide page,
[Compiling Lua to eBPF](../../guide/08-luaebpf.md), and what each construct compiles to is listed
in [Lua to eBPF by example](../../guide/09-luaebpf-by-example.md).

## The pipeline

The compiler and the loader run on the host, in the CLI's Lua, `lua5.5`. What reaches the kernel
is the object, through libbpf, and the verifier is the last check a program passes.

### The program file

A program file, `<name>.bpf.lua`, has two halves. Its body is compile-time Lua: it runs once, when
the file is compiled, and every value it computes, a table of ports, an offset, a map declaration,
is a constant of the program. The functions it hands to a program constructor, `bpf.xdp.program`
or `bpf.tc.program`, are the program, and their bytecode is what the compiler translates. The body
computes with the kernel's arithmetic, so a constant it leaves is the one a kernel script would
compute: `10 / 4` is `2` there too.

### One chunk, two builds of Lua

`lunatic`, the `luac` built from `lua/` with the kernel's configuration, compiles the program file,
and the CLI's Lua runs that chunk. It cannot load the chunk as `lunatic` writes it: the header
carries an integer `lua_Number`, and the opcodes and the metamethod events are numbered without
those `_KERNEL` leaves out, the opcodes of floats, `LOADF`, `DIV`, `DIVK`, `POW` and `POWK`, and the
events of `/` and `^`. Three modules bridge the two builds:

* `bytecode.c` prints, as a Lua table, what reading a chunk takes from the build that wrote it: each
  opcode's number and argument mode, the metamethod events, the instruction layout and the chunk
  format. `make` builds it twice, with `lunatic`'s configuration and with the CLI's, into
  `luaebpf.bytecode.kernel` and `luaebpf.bytecode.host`, so no opcode number is written in Lua.
* `undump.lua` reads a chunk field by field, as `loadFunction` in `lua/lundump.c` does, and rewrites
  one in another build's numbering: the CLI's header on `lunatic`'s chunk, and each opcode and
  metamethod event renumbered by name. The two headers are one size, and every opcode of the
  kernel's Lua is one of the CLI's, so nothing else in the chunk moves.
* `proto.lua` runs `lunatic -o -` on the file and loads the rewritten chunk. `proto.read` hands the
  translator a function's prototype, read from the function's own `string.dump` and numbered back
  as the kernel's Lua numbers its opcodes, so the translator reads the bytecode the body ran from,
  which is the bytecode the kernel's Lua would run.

A refusal names a file and a line, so `proto.read` takes only a function of a chunk loaded this way
with its source name. A function a module of the CLI's Lua defines, or one of a chunk `lunatic -s`
stripped, is refused: "a compiled function is defined in the program file or a kernel script it
requires, installed as source".

### What the body requires

The order in which `require` finds a module in the body is in
[Program files](https://luainkernel.github.io/lunatik/topics/02-running-scripts.md.html#program-files). `compile`, in `init.lua`, builds
it: while the body runs, `package.path` is the compile-time modules in `lib/` and
`package.cpath` is empty, a searcher `init.lua` adds finds the compiler's own `luaebpf.*` through
the host's path, and the last one, which `proto.lua` adds, loads a module under `/lib/modules/lua/`,
or, one missing there, among the copies `luaebpf.standalone` names, or under the directory
`luaebpf --scripts=` names alone, through `lunatic`, as the program file is loaded.
`linux.xdp` and `crater.struct` come from there, and a function a kernel script defines is compiled
as one the program file defines. `bpf.vmlinux` is the one `init.lua` loads before the body runs, so
the layouts the body reads come from the BTF `compile` opened.

### Programs and maps

A program constructor leaves each program in `programs.lua`: its function, its default verdict, its
error verdict, `XDP_ABORTED` or `TC_ACT_SHOT` if the file gave none, its name if it gave one, its
license, `Dual MIT/GPL` if it gave none, the ELF
section its kind names, `xdp`, `tcx/ingress` or `tcx/egress`,
from which libbpf reads the program type and the attach point, the actions a verdict of its type
may be, the range `luakfunc_action` holds a kernel callback to, its context: the kernel struct
the program reads, `xdp_md` or `__sk_buff`, what each of its methods is, a field read, a field read
and written, a number the context may lack or the packet, and whether the packet is read directly or
copied, and the kfunc its type's module registers,
`bpf_luaxdp_run` or `bpf_luatc_run`, which a call into the kernel Lua runtime lowers to.
`bpf.map.hash`, `bpf.map.array`, `bpf.map.lru_hash`, `bpf.map.percpu_hash`,
`bpf.map.percpu_array`, `bpf.map.lpm_trie` and `bpf.map.queue` check a map's spec, read the codecs
of its key and its value from it through `codec.lua`, and leave the map in
`maps.lua`, a queue's with no key, and a table a compiled function reaches is a map exactly when
`maps.lua` holds it.
`lunatik.runtime`, of the compile-time twin of the kernel's `lunatik`, takes the script a runtime
runs and returns a proxy of the metatable `src/emit/runtime.lua` keeps, and a method a compiled function
reads off a value goes to that module exactly when it finds its metatable on the value.

### Lowering

`emit.program`, in `src/emit/init.lua`, translates one program: its function, and every function that
function reaches, each compiled once for that program as a subprogram.
[The translator](#the-translator) is how.

### Instructions

`insn.lua` is the buffer the translator writes into. It holds records rather than bytes, so a jump
names a label placed later and a call names a function laid out afterwards, and every record
carries the Lua line it came from. `pack` resolves the jumps; a call to a subprogram and a
reference to a map keep the name the object relocates.

### The object

`writer.write`, in `writer.lua`, lays out the object with `elf.lua`, `btf.lua` and `strtab.lua`, in
the byte order of the kernel `lunatik.config` describes:

* each program's entry in the section its kind names, under a global symbol, and every subprogram
  in `.text`, under a local one, where libbpf resolves a call;
* `.maps`, each map BTF-defined: a struct of pointer-to-array members whose element counts libbpf
  reads as the map's type, entries, key size and value size, a `VAR` of that struct, and a
  `DATASEC` holding them; after the program file's maps, where a check may stop, `luaebpf_errors`, a
  `BPF_MAP_TYPE_PERCPU_ARRAY` of a `u64` count per place, keyed by the place's index, a `u32`;
* `license`, the string the programs' constructors name, `Dual MIT/GPL` where they name none,
  which the kernel reads for whether a program may call a kfunc;
* `.BTF`, a `FUNC` and its `FUNC_PROTO` for each compiled function, every parameter a `long`, a
  program's result an `int` and a subprogram's a `long`, a program global and a subprogram static;
* `.BTF.ext`, each function's `func_info`, and the `line_info` that quotes the Lua line each
  instruction came from, which is how the verifier's log quotes the program file. Under `--strip` each
  has an empty text and names the file without its directory, as the lines of `.data.luaebpf_errors`
  do: the records stay, since libbpf refuses a `.BTF.ext` with none;
* `.ksyms`, a `DATASEC` listing a `FUNC` of extern linkage for each kfunc a call names, the
  runtime's and the iterator's, whose prototype libbpf compares with the kernel's kind by kind, and
  an undefined symbol of no type, which the call's relocation names: libbpf resolves the kfunc in
  the kernel's BTF or the module's and writes the call's source register, immediate and offset;
* `.data`, the bytes a stop logs with: the two words of the rate limit, which a stop's block names
  first, so they head the section, aligned for the loads, and the format `bpf_trace_printk` prints
  a line with, each laid out once, under a local symbol of its offset that the `LD_IMM64` loading
  its address relocates against: libbpf makes the section an array map and writes the map and the
  offset there (`RELO_DATA`);
* `.data.luaebpf_errors`, the line of each place, one after another in the order of their entries
  in `luaebpf_errors`, each ending in its NUL, under a symbol as `.data`'s: libbpf makes a section
  of that prefix a map of its own, which a run pins beside `luaebpf_errors`;
* `.symtab`, `.strtab`, and a relocation section for each section that calls a subprogram or a
  kfunc or names a map or bytes of `.data` or `.data.luaebpf_errors`.

### The kernel it compiles for

`bpf.vmlinux`, in `lib/bpf/vmlinux.lua`, reads the kernel's BTF, the file `luaebpf --btf=` names or
else `/sys/kernel/btf/vmlinux`, for the offset and the width of each context field a program reads, so
no offset is copied from a header; it reads the file in the byte order its magic says and refuses
one whose order is not the object's. Three facts come from `lunatik.config`, which crater's
`generator/autogen.lua` writes from the kernel tree `make` is handed: the kernel's version, which says whether a loop
carries `may_goto`, 6.9 and later, whether the kernel has efficient unaligned access, which says
whether a read wider than a byte is compiled, and whether it is big-endian, which says the object's
byte order. A build host compiles for the kernel of the image it builds this way, with that tree's
config and that kernel's BTF. A kernel that publishes no BTF gets no object: `make install` leaves
the program files uncompiled there.

### The loader

`loader.c` is `luaebpf.loader`, a C module of the CLI's Lua over libbpf, 1.0 or later, and the half
of `luaebpf run` and of `lunatik run` that takes the object to the kernel. It opens the object with
a buffer for the verifier's log and loads it over the maps `adopt` handed it and the ones the load
creates, pinning none. `programs` lists the object's programs, each with its kind and its hook, as
its section says, and, once the object is loaded, its id and the program itself, an object that
holds its descriptor. `maps` lists the object's maps the same way, each with its type, its sizes,
its entries and its flags, whether it holds the object's own data, and, once the object holds it,
the map itself.
`link` links a program to a device, by XDP or at a tcx hook, the latter from libbpf 1.3.0,
and pins the link; a TC program takes the place the caller names on the hook's chain, first, last, or
before or after a link by its id. `openlink` opens a pinned link, an object that holds its descriptor
too: its `info` answers its id, its kind, its hook and the id of its program, its `program` the program,
from which the CLI puts a running script's programs on another device, its `update` gives it another
program in place, and its `detach` detaches it.
`openmap` opens a pinned map, a third object: its `info` answers its type, its sizes, its entries and
its flags, its `lookup` the bytes of an entry, those of each possible CPU for a per-CPU map, and its
`pin` pins it at a path.
Each of the three objects closes with `close`, `<close>` or the collector. `chain`, which a libbpf
older than 1.3.0 leaves out, answers the programs of a device's tcx chain at a hook in the order it
runs them, each with its link's id, which the CLI picks the place
from. `luaebpf.errors`, in `errors.lua`, opens a root's
`luaebpf_errors` and `luaebpf_errors-lines` and reads them back, each place's line split into its file,
its line and its reason, and its count summed over the entries of the possible CPUs: the
report reads the lines the kernel holds for the running program, not the object on disk, which a
`make install` or a `luaebpf -o` may have written again since the run. What
`lunatik run`, `stop` and `unload` do with these is in
[Compiled programs](https://luainkernel.github.io/lunatik/topics/02-running-scripts.md.html#compiled-programs).

`links.lua` attaches a list of loaded programs, as `programs` answers them, to a device over `link`. It
pins each link as `<program>-<device>-link`, so one loaded object takes several devices, and links the
programs in the list's order: the first TC program at a hook takes the place the caller names, and each
later one goes right after the link before it, whose id it reads through its pin. A place is beside a link,
by its id, or beside another run, by its root: `attach` then reads the hook's chain on that device and takes
the first or the last link of that run on it, so a run has its place on each device with no id named.
`detach` detaches the link under a pin, and `detachall` every link of a root, whose pins stay.

A run is what its root pins, and its devices are read from the names of its links' pins: `pins` lists them
all, and `devices` the links' by device. `extend` puts a run on more devices with no object: it opens the
programs the links of one device run, in the order of their ids, and attaches them to each new device. The
device it reads is the one that holds the most links, since an `attach` cut short leaves one with fewer. A
failure takes back the links the call made, so a run reaches all the devices named or none. `leave` detaches
the links of the devices named and removes their pins, and refuses to leave a run on no device, which is a
stop. The `update` of `links.lua` gives a list of pinned links the programs of a new object, named by the
caller, in the list's order: it holds every link and the program it runs before it updates the first, and
where one is refused, or an error or an interrupt ends the pass, the links updated take their old programs
back, the last first, so the links run the new programs all or none; its message names a link the kernel
does not give its old program back.

`pins.lua` names the pins of an object's maps under a root and says which it keeps. A map takes the pin
of its name, and the map of `.data.luaebpf_errors` `luaebpf_errors-lines`, whose hyphen keeps it from the
names a program file gives a map; the rest of `.data` takes none. Its `load` is the load of a new object
of a running script: it opens the pin of each map the program file declares, refuses one whose type,
sizes, entries or flags are not the declared ones, naming what differs, and has the object adopt the
rest, so the new programs read the entries the old ones left. A map the root does not pin is the load's
to create, and so are the counts and their lines, which are of the object's own places. The load pins
nothing, so a refused one leaves the root as it was, and `pin` pins each map of the loaded object but the
kept ones.

`runner.lua` is `luaebpf.run` and `luaebpf.stop` over the loader, the order of the steps and their
undo with no path of Lunatik's. A run opens the object, claims its root, loads, pins the maps and
attaches, and a step that fails or raises takes down what the ones before it left. Taking down
detaches every link before any pin is removed: a link whose last pin goes detaches from a work item,
after the command has returned. The root is any path, so a run claims only a directory with no pin
in it, which it makes without its parents, and a stop opens every file as a pin before it removes
one.

The public calls of `links.lua`, `pins.lua`, `errors.lua` and `runner.lua` answer nil and a message,
and raise inside: `refusal.lua` raises the message a call answers after nil, words the refusal of a
link's or a map's method with its pin, tells a pin that is not there from one that cannot be opened,
and catches once, at the public call.

### Building and installing

The compiler reads four things of Lunatik: `lunatic`, `lunatik.class`, `lunatik.config` and the kernel
scripts. This repository's `make` builds `lunatic` from `lua/` and `luac/`, has crater's `generator/autogen.lua`
write `lunatik.config` and the `linux.*` tables, and copies them with `crater.class` and
`crater.struct` into `standalone/`, which its `make install` puts beside the modules; `lunatik.class`
there is a link to the copy of `crater.class`.
`standalone.lua` is the one module that names the copies: it appends them to
`package.path`, so an installed Lunatik's `lunatik.class` and `lunatik.config` come first, and hands
`proto.lua` the command that runs `lunatic`, the copy before the one on the `PATH`, since the bytecode
tables are printed from the `lua/` it was built from, and the kernel scripts it reads after
`/lib/modules/lua`. The command, `bin/luaebpf`, goes to `/usr/local/bin`: it calls `luaebpf.compile`,
`luaebpf.errors`, `luaebpf.run` and `luaebpf.stop`, and requires nothing of Lunatik.

Beside the copies, `make` builds the two bytecode tables and `loader.so`. Lunatik's `make` runs it in
`luaebpf/`, where it mounts this repository, over its own mounts of `lua`, `luac` and crater.
`make install` of either puts the compiler under the host's Lua path as `luaebpf/` and the
loader under its C path. Lunatik's also puts `lunatic` beside `lunatik`, and then runs
`lunatik bpf` over the program files of its `examples/` and `tests/`, but the `luaebpf`
suite's, leaving each object at its script's path under
`/usr/local/lib/bpf/luaebpf/`, `LUAEBPF_OBJECTS_INSTALL_PATH`, where `lunatik run` looks for it
([Compiled programs](https://luainkernel.github.io/lunatik/topics/02-running-scripts.md.html#compiled-programs)), once it has removed
what its previous run left under `examples/` and `tests/` there.

## The translator

### Types and the walk

A Lua register carries a type through the function besides its word, because Lua's truth cannot be
read off the bits: `0` is true, and `false` and `nil` are both stored as zero. A number, a boolean,
nil and the answer of a call into the runtime are words the kernel holds; the context, the packet,
a map value the program has not tested yet and a struct map value are pointers the kernel holds,
read through their proxy; a table, a function or a string the body computed, and the method a call
on a proxy reads, are values only the compiler holds. Each type is a bit the module that makes it
declares, through `abstract.type`, with the classes `frame.lua`'s checks read: `word`, a value the
kernel holds as a word, `proxy`, a pointer read through its proxy, `untested`, a word the
program must test before the kernel reads it, and `optional`, an untested number that holds -1 where
Lua has nil, which one test in `frame.lua` narrows, and with what a value of it does under each opcode
that reads one: a field of it, a field written into it, an index into it, a method read off it and
the call of that method, its length and a call of it. The opcode looks the handler up by the
value's type, the value's `handler`, and does its own, a read of a table the body holds or a refusal,
with a value whose type declares none, which a register several types joined in is. A value of
one type may read in more than one way: a table the body holds is a compile-time value whether it
is a map, a queue, a struct codec or a runtime, and a lookup a map value whether its map holds a
struct, so the module that reads it declares a kind of the type, `abstract.kind`, a test of the value,
the handlers it reads by and, for a runtime, a codec and a queue, the name a refusal gives the value,
while the join reads the type alone.

`src/emit/init.lua` walks a function's bytecode carrying an abstract state, the type of each register
and the value the compiler holds for it, if any. A register no path has set holds `abstract.unset`, a
value of no type, so a lowering calls a method on whatever a register holds. Each edge leaves its
state at the instruction it reaches, and where two paths meet, the join in `abstract.lua` keeps the
types of both and a value only where both agree, or the other path's value where one left the register
unset. A numeric `for` jumps backwards, so the walk runs again until no state widens, at
most 16 times, and the code of the last walk is the one kept; a function whose types do not settle
is refused: "the compiler did not settle on the types of this function".

A value the body computed becomes a constant where a compiled function reads it: an integer, a
boolean or nil is loaded into a register, a table, a function or a string stays with the compiler,
and a float is refused: "'half' is a float, which a compiled function cannot hold".

### Registers and the frame

Lua registers 0 to 3 live in R6 to R9, which a call preserves, and the others in the frame, so a
value survives a call without the translator tracking which are live. R0 to R5 hold what one
instruction's lowering computes. Each frame reserves four words: the flag a callee raises, the
address of its caller's flag, and a map key and a map value, which a helper takes by address. A
frame has 512 bytes, so a function uses at most 64 Lua registers, and one that needs more is
refused: "the function needs 520 bytes of stack, over the 512 eBPF allows". A call into the
kernel Lua runtime writes the runtime's name and its arguments below the frame's deepest word,
where nothing outlives the call, and the same refusal names its line where the frame and those
words pass 512 bytes. A table a function builds as a map's key or a queue's record holds a word of
the frame per field it is given, below the Lua registers that spill and above the iterators of the
loops, where the field waits until a handler packs the table, below the frame's deepest word too, for
the helper that reads it.

### Where the interpreter would raise

A zero divisor, a read past the packet, a key or a value its map's spec cannot pack: where the
interpreter would raise, the compiled function jumps to its abort tail. In the program's own frame
the tail returns the program's error verdict, where its file names none `XDP_ABORTED`, the kernel's
verdict for a
program error, or `TC_ACT_SHOT` in TC, which has none; the default verdict is what the program
returns where its function returns no value. In a subprogram the tail stores a one through the
address its caller passed and sets R0, which the verifier reads on every path out, and the caller,
which reads the flag after every call, takes its own tail. A check that fails in any frame thus
ends the program with the error verdict.

Each check jumps first to a block of its own, placed after the tail, which counts the stop and logs
the line the interpreter's error would carry, `<chunk>:<line>: <reason>`, chunk and line as a
refusal spells them, and then jumps to the tail, through the destroy of every iterator the check is
in. The reason is the interpreter's text for the operation: `attempt to divide by zero` and
`attempt to perform 'n%0'` (`luaV_idiv`, `luaV_mod`), `'for' step is zero` (`forprep`),
`out of bounds` for a packet read (`luadata_checkbounds`) and a `skb:mark` or `skb:priority`
(`lunatik_checkbounds`), `unsigned overflow` and `integer overflow` for a map key or value
(`string.pack`), and `invalid action` for a verdict (`luakfunc_action`). A map write the map refuses
names the map and the write, "the map 'flows' refused the update", since the errno the kernel's
`bpf.map` raises is known at run time alone, and a `for` past the kernel's budget, which the
interpreter would run to its end, logs "'for' outruns the budget the kernel gives it". The caller
that reads a callee's flag logs nothing, so a stop is logged once, by the check that failed.

The block counts the stop first, at its place: each line a stop logs is one place of the object,
which its programs share, the writer laying out each line once, and the place's index is the order
the compiler met it in, so two checks of one line and reason count at one entry, and so does a
function two programs call. The block looks the entry up in `luaebpf_errors` with `bpf_map_lookup_elem`, as a map read
does, and adds one to what it finds: the entry is the CPU's own, and XDP, TC and
`BPF_PROG_TEST_RUN` run a program with bottom halves off, so the add is plain, and a stop on
another CPU counts in its own. A count in `.data`, a word beside each line, would lose a stop when
two CPUs stop at one place at once, and the atomic add that would keep it is an instruction the arm
and 32-bit x86 JITs do not take. The count is taken before the rate limit decides, so it takes
every stop, those the window keeps out of the trace ring among them, and the caller that reads a
callee's flag counts nothing, as it logs nothing. `src/emit/stops.lua` emits the block and declares the
map.

The block hands `bpf_trace_printk` the format `%s` and the line as its argument, so a byte of the
path past ASCII, which the helper refuses in a format before 7.1, and a `%` reach the ring as they
are. The helper limits nothing, so the block counts as `___ratelimit` does: `bpf_jiffies64` read
against the window's start, which opens again past `DEFAULT_RATELIMIT_INTERVAL`, and a count the
window logs up to `DEFAULT_RATELIMIT_BURST`, both kernel constants `autogen` takes into
`linux.ratelimit`. The two words are the object's, in `.data`, so every program of an object shares
one window, and a count read and written without a lock lets a stop that races another on a second
CPU through. The line is a constant of `.data.luaebpf_errors` rather than words written below the frame: the
verifier sums the stack of every frame of a call chain against 512 bytes
(`check_max_stack_depth_subprog`), and a line below each frame of the deepest chain
`call.bpf.lua` compiles would pass it.

### Calls

A call compiles its callee, a Lua function of the program file or of a kernel script it requires,
once per program, as a BPF-to-BPF subprogram, with the types of the arguments its first call passes;
a later call with other types or another count is refused: "'f' is called with a packet and
compiled with a number". The arguments go in R1 to R4 and the address of the caller's flag in the
register after them, so a function takes at most four: "a compiled function takes at most 4
arguments, not 5". An argument is a number or the packet: "argument #1 is a context, and a compiled
call passes numbers and packets". A call that closes a cycle is refused, "recursion through
'walk'", as the verifier refuses one. A callee answers one value, and Lua's nil fills every other
result a caller asks for.

### A call into the kernel Lua runtime

The `run` method of a runtime `lunatik.runtime(script)` returned, called in the program's own
function, `limits:run(a, b)`, lowers to the kfunc of the program's type, `bpf_luaxdp_run` in an XDP
program and `bpf_luatc_run` in a TC one, since the proxy belongs to no program type: R1 the address
of the name, NUL-terminated in the frame, where the kfunc writes the terminator again, R2 its length
with the NUL, R3 the context, R4 the address of the arguments, each a 64-bit word in order, which
the callback reads as `ctx:argument():getint64(0)`, `getint64(8)` and on, and R5 their size, R4 a
null pointer and R5 zero where the call passes none. The name's words are stored in the kernel's
byte order. `SELF` reads the method off the runtime, whose register holds no word, so
the arguments start one register past it. The call is refused from a function the program calls,
"'limits' can only be called from the program's own function", since a compiled call does not pass
the context; from a program whose parameter does not hold the context, "a call into the runtime
passes the context, which the program's parameter does not hold"; with an argument that is not a
number, "argument #1 is a boolean, and a call into the runtime passes numbers"; as a call of the
runtime itself, "a runtime is called through its method; write 'limits:run(...)'"; and through any
other method, "a runtime has no method 'call'; write 'limits:run(...)'"; and a `lunatik.runtime`
with no script is refused at its line, "lunatik.runtime takes a script".

The kfunc answers an `int`, the callback's verdict or `-1` where Lua has none to give: no softirq
runtime of the name with a callback attached, or a callback that raises, returns `nil` or a value
outside the hook's actions. Only R0's low 32 bits are defined after the call, so the answer is
sign-extended from them, into a type of its own, which the program tests before it reads, as a
lookup is: [Branches](#branches). Each call runs the interpreter on the packet path, so the
lowering records its line and the runtime's name, and `compile` returns a line per call,
`<file>:<line>: calls the runtime '<name>'`, in the order it met them, which `luaebpf` prints.

### The lowerings

Each instruction is lowered by the module of `src/emit/` whose member carries its opcode's name, over
what `frame.lua` holds of the function and `abstract.lua` of a register:

* `loads.lua`: `MOVE`, the `LOAD` opcodes, `GETUPVAL`, the table and field opcodes, `SELF` and
  `LEN`. A global or an upvalue resolves to the value the body left, a field of a table the
  compiler holds to that field's value, read when the function is compiled, and an index into a
  map to the map's helpers; a field of the context or of a struct map value goes to `context.lua`
  or `map.lua`, and a method call on a proxy is read back by `CALL`. A `GETTABLE` whose key is a
  string the compiler holds reads the name as `GETFIELD` does, and as `SELF` does where the `MOVE`
  of a receiver past its result comes before it: Lua writes `x.name` and `x:name` so past the
  function's 256th constant, or for a name longer than 40 bytes (`luaK_indexed`, `luaK_self`). It
  writes `x.name = v` there as `SETTABLE`, which is read as the `SETFIELD` it stands for.
* `method.lua`: the value `SELF` leaves for a method, which carries its receiver, and the hold of
  the `CALL` after it to that receiver, the register past the method: a loop's first pass may have
  read the method before a later pass widened that register. It holds it to the register it was
  read into too, since a variable may hold either of two methods where paths join, and to a call
  that passes that value, since one with no argument passes nothing past the method. Every method is
  held here, the `run` of a runtime among them, and the call is then lowered by the `method` handler
  of the receiver. A refusal names the receiver where the compiler holds it and the source names it.
* `arithmetic.lua`: the arithmetic and bitwise opcodes and their forms with a constant, `UNM`,
  `BNOT` and `NOT`, with Lua's semantics over 64-bit integers. `MMBIN` and its kin, which the VM
  runs only when an operand is not a number, emit nothing, since an operand that is not a number is
  refused.
* `branch.lua`: the comparisons, `TEST`, `TESTSET` and `JMP`. A test the types decide is the jump
  or nothing; any other is a conditional jump. See [Branches](#branches).
* `forloop.lua`: `FORPREP` and `FORLOOP`, the numeric `for`, whose iterations are counted up front
  as `forprep` in `lua/lvm.c` counts them: by the loop itself where the compiler holds its three
  values, which the verifier walks, and by the kernel's iterator otherwise, `bpf_iter_num_new`,
  `bpf_iter_num_next` and `bpf_iter_num_destroy` on a word of the frame, `i` read from the pass
  the iterator answers. Every jump out of such a loop, a return in it and a stop in it go through
  the destroy of its iterator, which `frame.lua` routes, since the verifier refuses a program that
  ends holding one.
* `call.lua`: `CALL`, the returns, and the invocation of a subprogram. A `return` with no value, or
  with nil, in a program returns its default verdict, as a hook reads both alike. A program's
  verdict is one of its type's actions: a boolean, or a value the compiler holds outside them, is
  refused, and a value the program computes is tested against the first and the last, two jumps to
  the abort tail. A subprogram's return is not a verdict.
* `context.lua`: the context proxy. The table of a program's constructor names the kind of each method,
  and the module holds a function per kind: `read` reads the field the method maps to, `readwrite`
  stores there first the value a setter is called with, and `optional` answers a number the context
  may lack, or, called with nil, calls the helper that clears it. `#skb` reads `len`. The kind of
  the method that gives the packet, `packet`, is `packet.lua`'s, which adds it.
* `packet.lua`: the packet proxy, which holds the context pointer. The table names the packet's kind
  too: a read of a `direct` one is held to its bounds, and of a `copied` one, TC's, made through
  `bpf_skb_load_bytes`, and each kind has the packet's length. The module holds the view of a struct
  over the packet, and what a method called on the packet, or on a codec, lowers to.
* `map.lua`: a lookup, an update and a delete through the kernel's helpers, the test that narrows
  a lookup, and the value or the struct field a lookup found.
* `key.lua`: `NEWTABLE`, the table a function builds as the key of a map keyed by a `struct` codec, or
  as the record it pushes to a queue of one, a class whose fields `SETFIELD` gives it, which two paths
  join by its own `join`, and which packs itself as `codec:pack` does where the handler of a map or of
  a queue takes it. A refusal made where it is packed names the key or the value, and one made before,
  where the compiler does not hold yet which of the two it is, names both.
* `queue.lua`: the push of one value to a queue, a number packed below the frame or a table that
  `key.lua` packs there, and the refusal of every other use of one.
* `runtime.lua`: the `run` method of a runtime, which `SELF` hands it, the call of that method into
  the kernel Lua runtime, which `method.lua` hands it, and the test of its answer, which `TEST` and
  `EQK` hand it.
* `helper.lua`: the call of a function of Lunatik's API that one kernel helper answers, `linux.time`
  among them, which `CALL` hands it. The compile-time twin under `lib/` declares the function by a row,
  whose fields `luaebpf.emit.helper.bind` documents, with the function's own documentation above it:

  ```lua
  return helper.bind("linux", {
  	time = {helper = "ktime_get_ns", takes = {"linux.clock.MONOTONIC"}, answers = abstract.INT},
  })
  ```

  A helper `linux.bpf` lacks is first added to crater's `generator/specs.lua`.

An opcode none of them lowers is refused with the reason `src/emit/init.lua` keeps for it, a positional
table constructor's, `SETLIST`: "a table constructor cannot run in the kernel; build it in the file
body".

`LUAEBPF_DROP`, an environment variable the CLI has no option for, names one mechanism the
compiler then leaves out, `divisor`, `bounds`, `loadbytes`, `verdict`, `action`, `lineinfo` or
`ksyms`, so the suite shows each one is what a case rests on ([testing.md](testing.md)).

## Limits

### What Lua writes that eBPF cannot run

eBPF has no heap, no call through a register and no recursion; its one exception, `bpf_throw`,
never returns to the program; and a compiled function calls no metamethod. So each of these is
refused at its line:

* a table constructor but the key of a map keyed by a `struct` codec or the value pushed to a queue
  of one, and `..`: "'..' cannot be applied in a compiled function";
* a closure made at run time, an assignment to an upvalue or a global, a write to a table that is
  not a map, a generic `for`, a to-be-closed variable and a `global` declaration;
* a vararg function, and a call with a variable number of values;
* a tail call, `return f(x)`, which is written `local r = f(x)` and `return r`: "a tail call cannot
  be compiled";
* `pcall`, the coroutines, and every other function written in C: "'pcall' is not a Lua function
  this program file declares";
* a call through a value the compiler cannot resolve, and recursion;
* a method call on a value that is not a proxy, and a function that returns more than one value;
* `nil` or a boolean in arithmetic, "attempt to perform arithmetic on a nil value", which Lua raises
  only when the line runs.

The verifier's rules behind them are in `kernel-notes.md`,
[Rules that shape the subset](kernel-notes.md#rules-that-shape-the-subset): no
recursion; no call through a register; three loop forms, a bounded loop the verifier walks, an
iterator and `may_goto`; `bpf_throw` unwinds one way; division and modulo by zero do not trap; no
heap.

### What eBPF offers that Lua does not reach

* A packet pointer. Lua has no pointer, so the packet is read through the methods of the kernel's
  `data` object, and the bounds are refused as numbers: "'data' is a packet bound, not a number;
  '#' on the packet is its length".
* An unsigned 64-bit integer. A Lua integer is signed, so the packet has no `getuint64`, "the packet
  has no method 'getuint64'", and every ordered comparison is signed.

### What the design gives up, and its way out

* A fifth argument. The register after the arguments carries the address of the caller's flag, so
  a function takes four; #2094 asks for five.
* Every name the kernel's objects do not publish. A proxy offers the names the object a kernel
  script reads offers, `luadata`'s reads, `luaxdp`'s and `luaskb`'s methods, since the interpreter
  running the same function is the oracle a compiled function is tested against
  ([testing.md](testing.md)): a read the kernel's `data` object lacks enters
  `luadata` first. `skb:vlan(nil)`, which takes a tag out, is a step `luaskb`'s
  `vlan` does not take: the compiled program alone has it.
* A view from a layer. `skb:data(layer)` starts where the header its layer names does, which no
  compiled read reaches yet: "'data' with a layer is not compiled yet".
* A wide read the verifier would prove aligned, on a kernel without efficient unaligned access,
  where every XDP read wider than a byte is refused (#2047): "'getuint16' reads more than a byte,
  and this kernel lacks efficient unaligned access".

The compiler does not price the verifier's own limits, the instructions it walks, the stack of a
chain of calls and the chain's depth ([Limits](kernel-notes.md#limits) in
`kernel-notes.md`): a program past them is refused at load, with the verifier's log, which
`lunatik run` prints and which quotes the Lua line.

## Branches

A comparison in Lua's bytecode is a test followed by a jump, which the VM takes when the condition
equals the opcode's `k`. Each one lowers to one conditional jump, taken under the same condition,
and an ordered one takes the signed jump, since an unsigned `BPF_JLT` reads a negative operand as
the larger. A comparison with a constant loads the constant into a register first.

Truth is read from a register's type, not from its bits. Lua calls `0` true and only `false` and
`nil` false, and a register holds `false`, `nil` and `0` as the same zero. So a number is true and
nil false when the function is compiled, and the test is the jump or nothing; a register whose
types are among boolean and nil is tested against zero at run time, since every zero it can hold is
false there. `if`, `and`, `or` and `not` lower over that reading, `TESTSET`'s copy of the value
included, and `not` of a register the types leave open is a one or a zero computed at run time.

An `==` between two registers of one type each is false where the types differ, as Lua makes it.
Between two numbers or two booleans it is a `BPF_JEQ` or a `BPF_JNE`; between two other values the
compiler holds, nil, a string, a table or a function, it is decided when the function is compiled.

A lookup is narrowed where the program tests it: `if v then` jumps on the pointer the helper
answered, reads the value on the branch that found it, and carries nil on the other, which is the
only place the verifier lets the pointer be read.

The answer of a call into the kernel Lua runtime is tested the same way: `if v then`,
`if not v then`, `v == nil` and `v ~= nil` compare it with the kfunc's `-1`, the number branch
reads it as the verdict, and the nil branch stores the zero word nil carries everywhere else, so a
program that returns it there returns its default verdict and a join of it with a boolean tests
false there. `v = v or 2` is such a test too, since Lua writes it as one. Every other read before
the test is refused by the checks a lookup meets, and so is a test of a register where a join met
the answer with another value, whose nil is `0` on the other path and `-1` on the call's, which the
word cannot tell apart.

