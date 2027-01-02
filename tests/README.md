# luaebpf Tests

The cases of the compiler. Output follows
[KTAP](https://docs.kernel.org/dev-tools/ktap.html) format.

## Requirements

- the compiler and this suite installed: `make` and
  `sudo make install tests_install` here, which puts
  the cases under `/usr/local/share/luaebpf/tests`, with crater's
  `tests/lib.sh`, which every case sources, and the kernel scripts they call
  under `/lib/modules/lua/tests_luaebpf`
- Root privileges
- Lunatik installed, `sudo make install` in its checkout, for the cases that load
  a program calling a kernel Lua runtime, which skip elsewhere with "Lunatik is
  not installed"
- a Lunatik that installs `crater.struct`, for the kernel scripts of **queue** and
  **lpm**, whose cases that run one fail over an older Lunatik

## Running

All cases:

```
sudo bash /usr/local/share/luaebpf/tests/run.sh
```

One case:

```
sudo bash /usr/local/share/luaebpf/tests/pass.sh
```

`run.sh` exits 1 naming `make tests_install` where `lib.sh` is missing, and
a case run alone exits 1 at the line that sources it, where bash names the file
it could not read. The cases of `lunatik run --dev`, `lunatik stop` and
`lunatik unload` are Lunatik's, in its `tests/luaebpf`.

## Cases

Tests for the Lua to eBPF compiler. Each case compiles a program file with
`luaebpf`, loads what it emits on the running kernel and runs it with
`bpftool prog run`; the object and the pins are removed in a `trap` that also
runs once up front. Skips when `luaebpf` or `bpftool` is missing, when
`/sys/fs/bpf` is not mounted, or when the kernel publishes no BTF.

Every corpus case is differential: each program keeps the value its function
computes in a map the program file declares and returns its default verdict;
the body runs the same programs on the host and writes what each kept beside
the object, and the case compares that with the 64 bits the compiled program
kept, and its verdict with the default. Where the interpreter raises, the
compiled program keeps nothing and owes the error verdict of its type instead,
`XDP_ABORTED` or `TC_ACT_SHOT`, and a stop writes the interpreter's error into
the kernel's trace ring, `<file>:<line>: <reason>`, and counts one stop at the
place of that line in the map `luaebpf_errors` the object declares. A case
that reads that line skips where no trace ring is mounted at
`/sys/kernel/tracing` or tracing is off, and reads it from an object whose
rate limit, ten lines every five seconds, the stops before it have not spent;
it reads the counts beside it through `luaebpf.errors`, the reader of
`luaebpf --errors`.

- **helpers**: no program: a copy of `run.sh`, alone in a scratch directory,
  runs in a mount namespace of its own whose tmpfs over
  `/usr/local/share/luaebpf/tests` hides `lib.sh` there and leaves the host's
  in place. It exits 1, its message names `make tests_install`, and it runs no
  case. Skips when `unshare` is missing.
- **host**: the body runs from the chunk `lunatic` compiles, rewritten for
  the CLI's Lua, and computes as the kernel does: `10 / 4` is the integer 2,
  and `"10" // 3` is 3 through the metamethod event the rewrite renumbers. It
  requires `bpf.xdp`, `linux.xdp.action` and `luaebpf.proto`, and loads a
  module installed as the stripped chunk `lunatic` writes, whose own `10 / 4`
  is 2. `luaebpf.proto.read` hands back a function's own bytecode, whose
  `numparams`, `maxstacksize`, first opcode, first line and source the body
  asserts, with `/` read as `IDIV`; a function and the one it returns, and two
  functions, written on one line, each read as themselves; and `xdp.program`,
  which the CLI's Lua compiled from source, is refused, and `string.len`, a C
  function, at the line that asks for it. No module of the host but a
  `luaebpf.*` one stands in for a kernel script: `crater.class` and
  `crater.struct` come from the kernel scripts though a Lua module on
  `LUA_PATH_5_5` and a C one on `LUA_CPATH_5_5` carry their names, and a
  `luaebpf.*` module the compiler itself does not load is reached through the
  host's path. The compiler's own read of `linux.bpf`, for the kernel's stack
  limit, comes from the kernel scripts too, though a Lua module on
  `LUA_PATH_5_5` carries that name.
- **scripts**: `luaebpf --scripts` names the directory the body requires the
  kernel scripts from in place of the installed ones, Lunatik's under
  `/lib/modules/lua` or, where it is not installed, luaebpf's own. Through a
  directory laid out as `/lib/modules/lua`, named relative to where the compile
  runs, whose `linux/xdp.lua` gives `PASS` a value no kernel gives it, read from
  the directory's `luaebpf.sentinel`, a name the compiler has no module of, and
  whose `crater.class` is a `crater/class/init.lua` of its own, the body's
  `crater.class` is that file and the program, which returns the `action.PASS`
  the body read, returns that value.
  `luaebpf.compile`, called in one process for the installed ones, then for a
  directory whose `luaebpf.sentinel` gives `PASS` another value and which lacks
  `crater.class`, which raises, and then for the first directory, named by its
  absolute path, reads that directory the third time and writes the object
  `luaebpf --scripts` wrote; after the one that raises, `package.path` and
  `package.cpath` are what they were before the first. The directory's
  `linux/bpf.lua` is the installed one until the case gives it a stack limit no
  frame fits, under which the program is refused naming that limit: the
  compiler's own read of the kernel scripts is the directory's too. Once the
  case removes the directory's `crater.class`, the module is not found, the
  message naming the directory's paths and none of the installed scripts', which
  hold one, and no object is written. The compile without `--scripts` reads the
  installed scripts, `--scripts` on a copy of them reads the copy, and the two
  write the same object. A copy older than the compiler refuses a program that
  reads what it lacks, naming the script and the name with no position of the
  compiler, and no object is written: `action.ABORTED` of `linux/xdp.lua`,
  `action.SHOT` of `linux/tc.lua`, `func.skb_load_bytes`, the whole `max` and
  `func.map_lookup_elem` of `linux/bpf.lua`, and the whole `default` of
  `linux/ratelimit.lua`, the last two under a program that stops.
- **standalone**: a program file compiles on a host without Lunatik, which a
  mount namespace of its own stands for: an empty tmpfs hides `/lib/modules/lua`
  and another `/usr/local/sbin`, where Lunatik installs `lunatic` and the CLI,
  so `lunatik.class` and `lunatik.config` are luaebpf's copies. `luaebpf.compile`
  compiles there the program file of **scripts**, whose body reads
  `crater.class` from the kernel scripts luaebpf installs, and one of **view**,
  whose body requires `crater.struct` and `linux.tc`; the first object loads and
  returns the `PASS` its body read. `luaebpf.errors`, which reads `linux.errno`,
  runs there too, and finds no error under a root that pins no program.
- **object**: no program file and no translator: the CLI's Lua assembles an
  XDP program of five instructions by hand with `luaebpf.insn`, a jump over
  one of them and a 64-bit immediate among them, and writes it with
  `luaebpf.elf` and `luaebpf.btf`, once little-endian and once big-endian,
  whatever the host's order. For each, `readelf` reads a relocatable eBPF
  object in that byte order whose sections are `xdp`, `license`, `.BTF`,
  `.BTF.ext`, `.symtab` and `.strtab`, the program a global `FUNC` symbol
  sized by its six slots, the instructions as assembled in that order with the
  register nibbles where `bpf_insn`'s bitfields take them in it, the jump's
  offset resolved and the immediate split in two, and `Dual MIT/GPL` in
  `license`; `bpftool btf dump file` reads the program's `FUNC` over its
  `FUNC_PROTO`, and the `.BTF.ext` header sizes one `func_info` and a
  `line_info` per source line, whose strings `.BTF` carries. The big-endian
  `.BTF.ext` is the little-endian one with every field swapped, and
  `llvm-objdump` reads the big-endian object for `bpfeb` as it reads the
  little-endian one for `bpfel`. Skips when `readelf` or `bpftool` is missing,
  or when `luaebpf` is not installed, and the `llvm-objdump` case where it is.
- **check**: no program: the CLI's Lua loads `luaebpf.check` alone, the
  check a refusal of the compiler that names its caller's line is written
  with. A condition that holds raises nothing and leaves its message
  unformatted, one that fails in a coroutine with no function outside the file
  that checks raises the message with no line, and one that fails in a function
  the file's own body called names the line of that call. **mapget** and
  **types** hold the line of a call from another file. Skips when `luaebpf` is
  not installed.
- **types**: no program: the CLI's Lua loads `luaebpf.emit.abstract`, joins
  values and declares types through `abstract.type`. One declared into `word` and
  `untested` takes a bit of its own, under its name, in those two classes and
  not in `proxy`, and one declared into no class sits in none; a class the frame
  does not read is refused at the declaring line, naming the class; and what a
  register no path set holds is named `undefined value`, has no handler, and
  joins a named constant or a table built as a map key into that value
  unchanged, in either order. Skips when `luaebpf` is not installed.
- **order**: the program files of **call** and **mapget**, copied under a
  first line that sets `luaebpf.emit.bigendian`, once to the host's order and
  once to the other, compile in either, the other's against the kernel's BTF
  swapped into that order, where mapget's packet reads find `xdp_md`: `readelf`
  reads each object in the order its body set, `llvm-objdump` reads the other
  order's objects for its target as the host order's for the host's,
  relocations included, and `bpftool` reads the same BTF out of both. With the
  body set to the other order, a map keyed in the host's explicit order is
  refused with its line, and one keyed in the other's, in `=` or in none
  compiles. The `llvm-objdump` case skips where it is not installed.
- **pass**: a file declaring two programs; `loadall` pins one per
  `xdp.program` call, `prog run` returns each verdict, the `license` section
  reads `Dual MIT/GPL`, and the BTF carries one `FUNC` per program; a program
  returning `nil` takes its default verdict, as one returning nothing does.
  With no `-o` the object takes the input's own name, and an `-o` the CLI
  cannot write exits 1 naming it.
- **lineinfo**: the verifier's log quotes the Lua line, its text, which v6.9
  and later follow with `<file>.bpf.lua:<line>`; with
  `LUAEBPF_DROP=lineinfo` it carries no Lua line, and with
  `LUAEBPF_DROP=verdict` the program never writes `R0`, is rejected, and the
  rejection still names the Lua line.
- **strip**: `luaebpf --strip` over a program file that calls a function of a
  module it requires. The object holds no line of the two files and neither of
  the directories they are in, which the object compiled without `--strip`
  holds. It loads, `bpftool prog dump xlated ... linum` prints the file's name
  and the line, and a stop in the program file and one in the module each log
  and count the file's name and the line. A program file the compiler refuses
  under `--strip` is named by its path. The case of the stops skips where the
  trace ring cannot be read.
- **arith**: every arithmetic and bitwise operator in its register, constant
  and immediate forms over negatives, zero, `-1`, `mininteger`, `maxinteger`
  and shift counts of 0, 1, 63, 64, 65 and `-1`.
- **divzero**: `// 0` and `% 0`, by a constant divisor and by one the program
  computes, return `XDP_ABORTED` and not the default the file names, and keep
  nothing, and one run of each logs "attempt to divide by zero" or "attempt to
  perform 'n%0'" at its file and line, once and alone, and counts one stop at
  its place and none at another, past twenty runs of `mininteger // -1`, which
  log and count nothing and spend none of the rate limit; twenty runs of one,
  in the object loaded again, log ten lines and count twenty, a run of another
  of its programs logs none after them and counts one, and a run six seconds
  later logs one more;
  `mininteger // -1` and `x % -1` match the interpreter; with
  `LUAEBPF_DROP=divisor` the programs keep the raw eBPF answers instead.
- **verdict**: a verdict the program computes at either end of its type's
  actions, `XDP_ABORTED` and `XDP_REDIRECT`, `TC_ACT_UNSPEC` and `TC_ACT_TRAP`,
  is returned, and so are both TC ends where the compiler holds them; one past
  either end, one whose low 32 bits are an action and whose high ones are not,
  and one a called function computes return the error verdict of their type,
  `XDP_ABORTED` or `TC_ACT_SHOT`, and not the default, one run past the last
  action and below the first on XDP and past the last on TC logging "invalid
  action" at the line of the return, once. A verdict the compiler
  holds outside the actions, a boolean, a value that is a boolean on one path,
  and a default verdict outside them are refused with their lines; with
  `LUAEBPF_DROP=action` the verifier still loads the programs and `prog run`
  returns the raw low 32 bits. A read past the frame in a program that names
  its error verdict, `XDP_PASS` or `TC_ACT_OK`, under another default returns
  that verdict, one run logging "out of bounds" at the line of the read, once,
  and counting one stop at its place, and the same read with no error verdict
  named returns `XDP_ABORTED` or `TC_ACT_SHOT`; a stop in a function two
  programs call returns the error verdict of each caller, `XDP_REDIRECT` or
  `TC_ACT_TRAP` where it names one and its type's where it names none; and a
  program that names one, does not stop and returns no value returns its
  default. An error verdict that is no integer or outside the actions is refused
  with its line.
- **branch**: every comparison in its register and immediate forms with a
  negative against a positive and with both sides equal, where `>` and `>=`
  answer apart, `if`/`elseif`/`else`, `and`, `or`, `not`,
  `TEST`/`TESTSET`, each of `<`, `<=`, `>` and `>=` held in a register as a
  boolean, which compiles it to the jump taken when it holds, where an `if`
  alone compiles it to the one taken when it fails, Lua's truth, where `0` is
  true, and `==` against `nil`, `true`, `false` and a captured string, which
  only the two types answer for once the compiler no longer holds the value.
  No row stops, and the run of the corpus writes no line into the trace ring.
- **forconst**: a numeric `for` whose bounds the compiler proves: forward,
  zero-trip, descending, a step above one, a negative start, a nested pair
  and a `goto` forwards, to the end of the body and out of the loop, and loops
  whose distance, or whose step's magnitude, is past `math.maxinteger`, none
  of them taking a `may_goto`.
- **forvar**: a numeric `for` whose bounds the program computes: the kernel's
  iterator counts its passes on every kernel, it takes a `may_goto` header on
  one that has it, verifies and terminates with the interpreter's answer; a
  break, a return, a stop and a goto out of two loops, alone and from an inner
  loop, and a stop in a function called inside one, each destroying the
  iterators it leaves; a step that is zero at run time, in the program and in a
  function it calls, returns `XDP_ABORTED`, and so does a loop of more passes
  than the iterator counts, or of a count past the int it takes, in either,
  keeping nothing; in the object loaded again, one run of a zero step, in the
  program and in a callee, of a division by zero in a loop and of each loop
  past what the iterator counts logs "'for' step is zero", "attempt to divide by
  zero" or "'for' outruns the budget the kernel gives it" at the line of its
  `for` or its division, once, and so do the loops past the `may_goto` budget
  where the kernel has it; a step that is zero at compile time is refused. On a kernel
  that has `may_goto`, two loops the iterator counts whole, one in the other,
  whose passes outrun the budget the kernel gives the `may_goto` of one call,
  counted or timed, return `XDP_ABORTED` and keep nothing; the case skips on a
  kernel without it.
- **call**: calls to file-declared functions as BPF-to-BPF subprograms: one
  call, two levels, four arguments, a shared helper, the deepest chain
  `MAX_CALL_FRAMES` takes with every level able to abort, a helper returning
  true or nil, which its caller tests, a call asking for two results, where
  Lua fills the second with nil, and a body that spills to the frame; a
  division inside a called function returns `XDP_ABORTED` and not the default
  the file names, a row past such a call adding one so that a caller that went
  on past the flag is not read as `XDP_ABORTED`, and a callee that reaches
  nothing but its abort tail still loads; one run of a division by zero six
  frames down, two and one logs the callee's line once and counts one stop at
  its place, and its callers log and count nothing; one static BTF
  `FUNC` per subprogram; five arguments, since the fifth register carries the
  abort pointer, a call short of an argument the callee declares, and
  recursion refused with their lines.
- **btfview**: `bpf.vmlinux` against `bpftool btf dump file
  /sys/kernel/btf/vmlinux format raw`: the size of `xdp_md` and `__sk_buff` and
  the byte offset and four-byte width of every field the context proxies
  expose, `iphdr`'s whole-byte members, its bitfields no field of the layout
  and its anonymous union absent from it though the dump names them, every
  member reported of `xdp_md`, `__sk_buff`, `iphdr`, `tcphdr` and
  `flowi_tunnel` marked `bigendian` exactly where the dump types it `__be16`,
  `__be32` or `__be64`,
  every bitfield the dump names of `iphdr` and `tcphdr` reported with a mask of
  its width under a naturally aligned load that covers it, views of those two
  layouts reading the version, `ihl`, total length, protocol, destination
  port, `doff` and flags of the corpus's SYN and ClientHello, a BTF the case
  writes, of a struct with a bitfield of an `int`, reported signed, one that
  crosses the four bytes of its type, reported under the load of eight that
  covers it, and one no load of eight bytes covers, absent though `bpftool`
  names it, and a struct the kernel does not publish raising a message that
  names it. `luaebpf --btf` on a
  copy of the kernel's BTF answers the same layouts and writes the same object;
  the kernel's BTF swapped into the byte order the host does not use, which
  `bpftool` reads as it reads the kernel's, answers the same layouts through
  `--btf` to a copy of the program file that sets `luaebpf.emit.bigendian` to
  that order, but for each bitfield's shift, which counts from the other end of
  the same load. A BTF of another order than the object's is refused naming both,
  the swapped one for an object in the host's order and the kernel's for one in
  the other, and so are a `--btf` that cannot be read, one that holds no BTF
  header, an ELF object, and one cut short of what its header sizes, each
  naming the path.
- **ctx**: one program file declares both kinds, so the object carries an `xdp`,
  a `tcx/ingress` and a `tcx/egress` section and `loadall` reads each program's
  type off the section it sits in, the egress one answering `#skb` as the
  ingress one does. The XDP programs read `ctx:ingress()` and `ctx:queue()`,
  the kernel's XDP ctx object's spelling, and the TC
  ones `#skb`, `skb:ifindex()`, `skb:hash()`, `skb:mark()` and
  `skb:priority()`, the kernel's
  skb object's, each answering what `prog run` was told to build the context
  from, the hash 0 since `prog run` sets none, the body having written those
  bytes at the offsets `bpf.vmlinux` reports; `skb:priority(v)`, of a
  constant, of `U32_MAX` and of a value computed from `#skb` with the field's
  top bit set, answers `v` back through the kernel's own context, the constant
  in `ctx_out` too, and a value the program computes past 32 bits or below zero
  returns `TC_ACT_SHOT` and leaves `ctx_out` with the priority it was
  given, one run of each logging "out of bounds" at its line, once.
  `skb:mark(v)`, of a constant and of a value computed from `#skb` with the top
  bit set, answers `v`, the constant in `ctx_out` too, over a mark `prog run`
  was given apart from the priority, and a computed mark past 32 bits or below
  zero returns `TC_ACT_SHOT` and leaves `ctx_out` with the mark it was given,
  one run of each logging "out of bounds" at its line, once. A
  field read or assigned on either context, `ctx.ingress_ifindex`,
  `ctx.rx_queue_index`, `skb.len`, `skb.priority` and `skb.mark` among them,
  `#` on an XDP
  context, `ingress_ifindex`, which the kernel's skb object does not carry, a
  field the struct does not carry, `skb:priority` and `skb:mark` given a boolean
  and a constant past 32 bits or below zero, `skb:connmark()`, which the
  kernel's skb object has and the context does not, `skb:vlan()` read before a
  test, in arithmetic, by `==`, by `<`, as a setter's value and where a join met
  it with another value, `ctx.data`,
  `ctx:data()` on XDP and
  `skb:packet()` on TC, each the other's name for the packet, and
  `skb:data("net")`, a layer no compiled read reaches yet, are refused with
  their messages and lines.
- **packet**: every accessor the kernel's `data` object publishes, `#`, an
  offset an earlier read computed, a read inside `examples/common/sni.lua`'s
  `u16` helper and an accessor asked for two results, where Lua fills the second
  with nil, each over the five packets of `packets.lua` through `ctx:packet()`
  and through `skb:data()`, against the interpreted twin reading the same
  bytes with `string.unpack`; a method neither proxy has, `getuint64` among
  them, is refused by name, and so is an accessor called without an offset or
  with one that is not a number, and a function an earlier call compiled for a
  number that a later one hands a packet. An XDP read wider than a byte is
  refused, and a byte read is not, where the kernel lacks efficient unaligned
  access, while a TC read that wide compiles, since `bpf_skb_load_bytes`
  copies its bytes into the frame: the program file's body sets
  `luaebpf.emit.unaligned` to the answer such a kernel gives, since the suite
  runs on x86 and arm64, which always have it.
- **bounds**: a read one byte past the last, one above the offset ceiling, one
  that lands in the whole ClientHello but past the truncated one, one at a
  negative offset the program computed, and one past 32 bits whose low 32 name
  the packet's first byte, each through `ctx:packet()` and through
  `skb:data()` and declared under two defaults, each returning `XDP_ABORTED` or
  `TC_ACT_SHOT` whatever default the file named, one run of a read past the
  end and of one above the ceiling on XDP, and past the end and past 32 bits on
  TC, logging "out of bounds" at the read's line, once, and so does a read past
  the end in a program file named `ação.bpf.lua`, whose path the line carries
  as it is; with `LUAEBPF_DROP=bounds` the
  object is still written and the verifier refuses it naming an invalid packet
  access, and with `LUAEBPF_DROP=loadbytes`, which drops the test of what
  `bpf_skb_load_bytes` answers, it verifies and the TC reads past the last byte
  and above the ceiling keep 0, the second since a TC read tests its offset
  against `INT_MAX`, the helper's own bound, and not against the ceiling.
- **nonlinear**: `skb:data()` on an skb that is not linear, which `prog run`
  builds only from v6.19: the TC program is attached with `tc` to the egress of
  a veth pair whose peer sits in a namespace, lets a packet shorter than 1024
  bytes out, and drops a longer one whose `#skb:data()` is `#skb` and whose last
  byte is an `X`, letting the rest out. A short ping is answered, and of two
  long ones, which `ip_append_data` builds linear, the one of `Y` is answered
  and the one of `X` is dropped; of two TCP segments carrying 1024 bytes, whose
  payload `tcp_sendmsg` keeps in page fragments past the linear head, the one
  of `Y` reaches the listener and the one of `X` does not, as the kernel's
  `skb:data()` reads such an skb in a tc callback. Of two
  pings of 65507 bytes, packets of 65549 with their headers, which the veth's
  MTU of 65535 lets out whole, the one of `Y` is answered and the one of `X` is
  dropped, by a read of the last byte of a packet past 65535 bytes. The same
  program attached at the host side's ingress, in a run of its own, answers the
  pings and the segments the namespace sends the host the same way. Skips the
  device cases without `socat` or `tc`.
- **mark**: the mark a compiled TC program sets is the one the netfilter rules
  after it read: a program that sets `skb:mark(2)` on every packet and lets it
  through is attached by `luaebpf run --dev` at the tcx ingress of a bridge's
  port, a veth whose peer sits in a namespace, and a rule of an nft bridge
  table at prerouting counts the echo requests carrying mark 2. Three pings from
  the namespace to the bridge's address are answered and the rule counts three,
  since `__netif_receive_skb_core` runs tcx before the bridge's `rx_handler`,
  which runs `NF_BR_PRE_ROUTING` on the same skb. Skips without `nft`, on a
  kernel whose configuration lacks a bridge, nftables' bridge family or tcx,
  and where luaebpf's loader names a libbpf older than tcx.
- **vlan**: `skb:vlan()` at the tcx ingress of a port, a veth whose peer sits in
  a namespace and sends each frame twice, as it is and with an 802.1Q tag in its
  bytes, which the kernel takes out before the program runs. A rule of an nft
  netdev table at the port's ingress, after tcx, counts the frames that pass:
  the program drops the frame without the tag and passes the one with it, where
  `skb:vlan()` is the ID the frame's payload names and the EtherType at offset
  12 is the frame's own, for a tag of ID 10, one of ID 0 and one with every bit
  set, whose ID is 4095; with no program at the port every frame passes. One
  function, compiled into a program and run by the tc callback the program calls
  over the same skb, reads the same of each frame; that case skips where
  Lunatik is not installed or `luatc` publishes no BTF. Skips without `nft` or
  `socat`, on a kernel whose configuration lacks nftables' netdev family or tcx,
  and where luaebpf's loader names a libbpf older than tcx.
- **untag**: `skb:vlan(nil)`, which takes the tag a TC program's skb carries out
  through `bpf_skb_vlan_pop`. An argument that is not nil, a number, what
  `skb:vlan()` answered or two nils, is refused with its message and line. Over
  kernel scripts whose `linux.bpf` lacks `func.skb_vlan_pop`, a program that
  takes a tag out is refused naming it, and a TC program that takes none compiles.
  Under `BPF_PROG_TEST_RUN`, a program that drops where the step answers false
  passes a frame with no tag and drops one of 14 bytes whose EtherType is 0x8100,
  which the kernel cannot read the 18 bytes of. At the tcx ingress of a bridge's
  port, a veth whose peer sits in a namespace sends frames with no tag, one and
  two of ID 0, and two whose second has ID 10, and a capture past the bridge shows
  the tags that are left: one step leaves the frame of two tags with the second
  alone, two leave it with none, a frame with no tag crosses as it was, and each
  crosses with all its tags with no program at the port. The program reports the
  EtherType it reads, through a packet proxy taken before the step, and what
  `skb:vlan()` answers after it. The rows that need the port skip without `socat`
  or `tcpdump`, on a kernel whose configuration lacks a bridge or tcx, and where
  luaebpf's loader names a libbpf older than tcx.
- **mapget**: the maps a program file declares are created and pinned by
  `bpftool prog loadall ... pinmaps`, each as the type its constructor names,
  and every program is run against the empty
  maps and against maps the case seeded from the shell: a key present in a hash
  and in an LRU hash, a key absent from it, a key computed from the packet, an
  array index in range,
  where a lookup answers a pointer to zeros and Lua reads 0 as true, one past
  the array's entries, a lookup whose pointer is spilled to the frame, a
  register nil on the path that skips the lookup, tested as the lookup is, on a
  frame that takes the lookup and on one that skips it, a key
  the program computes past its unsigned or its signed spec, whose low bytes are
  a seeded key, which stops the program, and a negative key a signed spec
  packs. Each program keeps what it finds in the map `results`, and the program
  file's body writes what each owes either way, from the constants and specs
  the programs were compiled against, a key `string.pack` refuses owing
  nothing. An untested use, a string key, a
  method call on a lookup and a register two lookups in different maps merge
  into, at a branch or through a loop's back edge, are refused with their
  messages and lines, and so is a declaration the
  object cannot carry: a key spec of two values, one that pads its integer, a
  value spec Lua cannot read back or reads as a float, a width no load covers,
  no entries, a name BTF cannot spell, `luaebpf_errors`, the map the compiler
  counts the errors in, an array keyed by eight bytes, a foreign byte order, a
  name declared twice and a constructor without a name.
- **mapset**: the programs run first and the shell reads the pinned maps
  afterwards, so what is asserted is what the kernel kept: an update under a key
  the compiler folded in and one the program computed from the packet, a delete
  of a seeded entry, a delete of a key that was never there, and an update of an
  array entry, all against the bytes the program file's body wrote from the
  constants and specs the programs were compiled with. A value the program
  computes past its unsigned or its signed spec, and a key past its spec in an
  update and in a delete, return `XDP_ABORTED`, and the entries their low
  bytes name are found untouched; a negative value a signed spec packs is kept.
  A write the map refuses, an index past an array's entries, a second key in a
  hash of one entry and a delete from an array, returns `XDP_ABORTED`, and
  what the map held is kept. In the object loaded again, one run of each of
  those stops logs at the write's line, once, `string.pack`'s "unsigned
  overflow" or "integer overflow", or "the map '<name>' refused the update" or
  "the delete". A value that is not a number is refused.
- **lpm**: a longest-prefix-match map a program file declares, keyed by a
  `struct` codec of a length and an IPv4 or an IPv6 address, is created and
  pinned as a trie with `BPF_F_NO_PREALLOC`, by keys of 5 and of 260 bytes too.
  Under two nested prefixes of each family, seeded from the shell with the bytes
  the codec packs, a program finds the longer one's value for a source address
  under both, the shorter one's for one under it alone, and nothing for one
  under none. In a map of 100,000 prefixes of each family, `/16` to `/32` and
  `/48` to `/128`, which one `bpftool batch` fills, it finds what the program
  file's body answers by trying each length, for 16 addresses inside them and 16
  outside. The shell reads a prefix the program adds and the shorter one that
  answers once it deletes the longer, whose second delete does not stop it. A
  length past the address's bits and a prefix past the map's entries return
  `XDP_ABORTED` and leave the map as it was. A kernel script opens each trie with
  the kernel's `bpf.map.lpm_trie`, adds a prefix the program then finds, and
  removes it, skipped where Lunatik is not installed. A key of one integer and codecs of 4 and of 261 bytes are refused
  with their lines. The case needs a Lunatik whose `linux.bpf` carries
  `map_type.LPM_TRIE` and `flag.NO_PREALLOC`, as every program file that requires
  `bpf.map` does.
- **percpu**: a `percpu_hash` and a `percpu_array` a program file declares are
  pinned as those types, and a program that adds 1 to one key of each, with a
  lookup and an update, runs pinned to every online CPU at once, a hundred
  thousand times on each: the values each CPU holds under the key, read back
  through the loader, sum to the runs made in both maps, no add lost; skipped
  on a host of one CPU. A `percpu_array` keyed by eight bytes is refused at its
  line, as an array is.
- **queue**: a queue map a program file declares, which a compiled function
  pushes to. The record of a `struct` codec, a field of each width, two signed
  and one big-endian among them, is queued as the bytes `codec:pack` writes,
  zero over the padding and a bitfield, though the push before it left all ones
  below the frame, whether the record is a table built in the call or a local
  given a field by assignment, which names its fields in another order than the
  codec lays them out. Each frame of a known stream pushes one record carrying its
  number, and a kernel script pops them with the kernel's `bpf.map`, in order,
  and nil past the last, skipped where Lunatik is not installed. A stream longer than the queue, with nothing reading,
  gets `true` for the numbers the queue takes and `false` for the rest, the
  program counts the drops, which are the excess, and the queue holds the
  numbers it took first. A value the program computes past its spec, a number or
  a field of a record, returns `XDP_ABORTED` and queues nothing, and the former
  logs "unsigned overflow" at its line. A known value past its spec, of a scalar
  and of a field, a push of no value or of two, a value that is not a number, a
  table for a scalar spec, a number for a codec, a record with a field missing,
  one the codec has not or a bitfield, a field that is not a number, a copy of a
  record, into another local or back into its own, a record a condition may
  leave out, a field whose offset its width does not divide, an index, a write
  and a read by name of a queue, a method other than `push`, and a declaration
  with a key, in a foreign byte order or of a width no eBPF store covers are
  refused with their lines. The case needs a Lunatik whose `linux.bpf` carries
  `func.map_push_elem`, and fails at its first compile, naming the constant,
  over one without it.
- **struct**: a map whose value spec is a `struct` codec, read a field at a
  time: one field of every width and signedness with a gap the codec reads as
  padding and a field marked `bigendian` of each width, a signed one and a
  byte, which a compiled read does not swap, among them, and a layout
  `bpf.vmlinux` read out of the running kernel's BTF seeded with an IPv4
  header, whose `tot_len` the layout marks `bigendian` and whose `ihl` and
  `version` are bitfields, each answering what the same codec, or for a
  bitfield its view, reads off the bytes the case seeded. A value of 40016 bytes
  reads as its codec's view does at offset 32767, the last an instruction holds,
  at 32768, the first it does not, and at a signed big-endian field and a signed
  bitfield further on, two fields through one pointer and one through a pointer
  that spills to the frame. A write to a field or to
  the whole value, a field the
  codec does not carry, an index into the value, a constant, one a local holds
  and one the program computes, a field whose width no eBPF load covers, a spec
  that is neither a format nor a codec, and a field read through a value two
  struct maps merge into are refused, and so is a lookup the program has not
  tested, a field read of it as a value that may be nil and an index into it
  and a write to it as they are on the tested value. A field wider than a byte
  is refused, and a byte field is not, where the kernel lacks efficient
  unaligned access, the program file's body setting `luaebpf.emit.unaligned`
  as in **packet**.
- **structkey**: a map whose key spec is a `struct` codec, keyed by a table the
  compiled function builds, its fields given by name: a hash keyed by the IPv4
  five-tuple with padding after the protocol and an LRU hash keyed by the IPv6
  one in 37 bytes, read from a TCP frame, find the entry the shell seeded under
  the bytes the kernel's `bpf.map` packs for the frame's tuple with the same
  codec, and miss it on a frame that differs in any one field; a prefix key whose
  eight-byte halves sit at offsets four and twelve verifies, finds and misses
  alike. An update and a delete under each tuple are what the shell reads under
  those bytes. A field the program computes past its width and sign returns
  `XDP_ABORTED`, leaves the map empty and logs `string.pack`'s error at its
  line. A field the codec lacks or the key is not given on some path, a known
  field that does not fit, a field given by index or a computed name, a
  positional constructor, an integer key, a table key of a scalar map, a field
  that is not a number, a copy of the table, into another local or back into
  its own, and every other use of it, a key past the stack and an array, a
  field width and a key spec the object cannot carry are refused with their
  lines.
- **time**: the clock a program reads, `linux.time(clock.MONOTONIC)`, over an
  LRU hash whose entries hold the time they were written at and which nothing
  deletes from. A TC and an XDP program whose first run writes the entry drop
  on that run and on the next one, while the entry is younger than five
  seconds, and pass once it is not; so does an XDP program whose first run is on
  one CPU and the others on another; and one drops and then passes by the
  entry a kernel script wrote with Lunatik's `linux.time`. A call with no
  argument, after one that left `MONOTONIC` in the register its argument takes,
  a call with `BOOTTIME` or with a number the program computes, and a call in
  the body are refused with their messages and lines. The compiles read the
  kernel scripts luaebpf installs, since the `linux.bpf` of an installed Lunatik
  may lack `ktime_get_ns`. Skips the case of two CPUs on a host with one, and
  the kernel script's where Lunatik is not installed.
- **bind**: a function bound to a kernel helper by nothing but a row of the
  table a program file gives `luaebpf.emit.helper.bind`, as `linux.jiffies` is
  to `jiffies64`. An XDP program whose first run keeps the count of ticks in a
  map passes, and drops on the run a second later by the ticks
  between the two, which neither the nanoseconds of a clock nor a count read
  once would give; and a row naming a helper `linux.bpf` does not carry is
  refused, naming it. The compiles read the kernel scripts luaebpf installs,
  as **time**'s do.
- **view**: `codec:view(p, at)` in a compiled function, a field read by name as
  one packet read at the view's offset plus the field's, over the five packets
  of `packets.lua` through `ctx:packet()` and through `skb:data()`, against the
  interpreted view of `crater.struct` reading the same bytes: of the kernel's
  `ethhdr`, `iphdr` and `tcphdr` as `bpf.vmlinux` lays them out, the
  big-endian `h_proto`, `tot_len`, `dest` and `seq`, the byte `ttl`, the
  `__sum16` `check` in the kernel's order, the bitfields `version`, `ihl`, `doff`
  and `psh`, and the TCP header at the offset `ihl` gives, and of a codec the
  body writes over the source address, a signed byte, a signed big-endian field,
  a signed native one, a signed bitfield and a big-endian field of eight bytes.
  Each view is made in a function the program calls with the packet, and in the
  program's own frame, where a read past the end, `doff` on the ICMP echo,
  stops the program after an earlier field kept its value, one run of it in the
  called function logging "out of bounds" at the line of the read, once, on XDP
  and on TC, and a view each arm of a branch makes of the one struct is read
  where the arms meet. A view with no
  offset, where an earlier call left a number in the register the offset would
  take, over the context or at an offset that is not a number, another method
  of a codec, a field the layout lacks, a write, an index, a method on the view,
  a view passed to a function or returned, one that may be nil, one two structs
  merge into, a read in a function that assigned the parameter its packet came
  in and a width no eBPF load covers are refused with their messages and lines. An
  XDP field wider than a byte, a two-byte bitfield's load among them, is refused,
  and a byte field and a bitfield of a byte are not, where the kernel lacks
  efficient unaligned access, while a TC field that wide compiles, as in
  **packet**.
- **far**: a method or a field named past the function's 256th constant, which
  Lua writes as `GETTABLE` with the name in a register, after the `MOVE` of the
  receiver for a method: `ctx:packet()`, `p:getbyte(0)`, `ethhdr:view(p, 0)` and
  its `h_proto`, after 300 statements of a constant each, verify and drop the
  packet their reads match; a struct map value's field read there verifies, so
  does an update under a struct key given its field there, and `limits:run(n)`
  there compiles. A name the receiver lacks is refused by the message
  the short form gives, a method named by more than 40 bytes among them, and a
  method read by index, `m = p[k]`, is refused where it is called on another
  value, with no argument or from that variable, and where `==` compares it,
  and so is a runtime's `run`, called on another runtime or on a number among
  them; a codec's `view` and a queue's `push` are refused on another codec and
  another queue, and the message names the runtime, the codec or the queue the
  method was read off. A write by name, which Lua writes there as `SETTABLE`, is
  refused by the short form's message: a field of the context, its packet bound,
  a field of a struct map value and a global.
- **refuse**: every construct the phase 1 subset refuses, one program file per
  row, asserted on its exact message and Lua line, on the non-zero exit, and
  on no object being left behind; a global, a table of the body and a map's
  field written through an upvalue, a table of the body indexed by a value the
  compiler does not hold, a field of a table the function builds given a
  boolean from a register, a verdict that may be nil, which a register
  cannot tell from `0`, a join compared by `==` and by `<`, tested and in
  arithmetic and a string the body holds, alone and joined with another, each
  refusal naming the type the register holds first and what else it may be,
  arithmetic on a join of three types naming the other two, nil last, and
  on one that holds no nil naming none, a test of a join of nil and the
  context, a type the compiler declares after nil, naming the context first
  and nil last, a float the CLI's `math`
  returns, as a value, as a
  table's field and as the default verdict, a float literal `lunatic` refuses
  to parse, a C function handed to `xdp.program`, in a call the body returns
  and at the line of one it does not, a return of two values, a call whose
  arguments are all another call returns, one with more arguments than the
  function was compiled with, a `for` whose limit is nil, a function the CLI's Lua
  compiled from a string, a map key the compiler holds that its spec does not
  pack, in a register and as a `GETI` index, a value it does not pack, and
  `xdp.program` and `tc.program` called with no default verdict, with options
  and with none, at the line of the program's function, among them. A function
  with a jump past what the 16 bits of an eBPF jump's offset hold is refused at
  the line it is defined at with the instructions it compiles to: one of 1057
  reads of the packet, whose last stop jumps too far back, one whose `if` spans
  32768 instructions, and a callee of 1057 reads, at the callee's line. A
  function of 1056 reads, one whose `if` spans 32767 and one whose `for` jumps
  32768 back to its body, the last offset each way, compile, though each is
  longer than a jump reaches, and the instructions of each are read off the
  object, so a lowering that moves a function off its edge fails the row. The
  three that compile skip where binutils' `size` is not installed.
- **count**: a thousand stops on each of two CPUs at once sum to two thousand,
  skipped on a host of one CPU; the places of a program file are its lines a
  stop logs, each once in the order the compiler met them: two reads of one
  line are one place, which a stop at either counts, and a division and a
  modulo on one line two; a function two programs call is one place, which a
  stop of each counts, and the file names it `luaebpf_errors`, which the
  object keeps for the map and names the function otherwise; and a program
  file that stops nowhere declares no `luaebpf_errors` and carries no lines,
  and in one that names its program and the function it calls
  `luaebpf_errors`, the object keeps the name all the same: the program takes
  `luaebpf_error_2` and the function `luaebpf_error_3`, as a second and a
  third function of one name do, the run pins the link as
  `luaebpf_error_2-<device>-link`, and `luaebpf --errors` prints nothing
  and exits 0. Then a run of
  `stopper.bpf.lua`: the run pins `luaebpf_errors` and `luaebpf_errors-lines`
  beside the link, `luaebpf --errors` prints nothing before a stop, then
  `1 <file>:<line>: out of bounds` and `2 <file>:<line>: out of bounds` for the
  read a frame of the Ethernet header alone stops at, which the case runs by
  the id the device carries, and nothing for the division no frame stops at; a
  second run starts at zero, a stop takes the pins down with the root, after
  which `--errors` exits 1, and `--errors` with `-o`, `--btf` or `--scripts`,
  with a second root, or with no root, exits 2 with the usage.
- **budget**: the "processed N insns" figure the verifier prints for the
  worst program of each corpus, reported as a comment and asserted under a
  ceiling; the calls into the kernel Lua runtime are counted where Lunatik is
  installed and the kernel publishes `luaxdp`'s BTF.

The cases of `luaebpf run` attach the object they compile under the root
`/sys/fs/bpf/tests_luaebpf_run`, **command** under one of its own, on a veth
pair of the suite's own, and take it down with `luaebpf stop` before they read
its verdict.

- **scheduler**: compiles only. A sched_ext scheduler `bpf.scx` declares, whose
  `init` divides by what it read from a map and loops up to the quotient,
  compiles into an object whose `.struct_ops.link` section has one relocation,
  to `init`'s function, renamed from the scheduler, and `init` returns `-1`
  where it stops. A second scheduler, a name that is no C identifier or that a
  map took, an `init` that is no Lua function, that takes an argument, that
  returns a boolean, a value that may be nil or one no `s32` holds, or that
  calls the runtime, and a device program declared before or after the
  scheduler are each refused with its message. Skips where the kernel's BTF
  carries no `sched_ext_ops`; Lunatik's suite registers a scheduler.
- **license**: the license a program file names in its constructors' options.
  An XDP and a TC program naming `GPL` compile into an object whose `license`
  section reads `GPL`, and `bpftool` reads both loaded GPL-compatible; under
  `Proprietary`, which `license_is_gpl_compatible` does not count, both load
  and neither is GPL-compatible, and `luaebpf run` attaches an XDP one and a
  TC one, the TC one by tcx. Under it, an XDP program that may stop, dividing
  by zero, compiles and is refused at load with the verifier's "cannot call
  GPL-restricted function from non-GPL compatible program", since its stop logs
  through `bpf_trace_printk`. Under it, an XDP and a TC program calling the
  runtime compile and the run of each exits 1 with the verifier's "cannot call
  kernel function from non-GPL compatible program", leaving nothing behind,
  each skipped where Lunatik is not installed or its module publishes no BTF;
  the TC runs skip where `luaebpf.loader` names a libbpf older than 1.3.0,
  which has no tcx. A constructor
  whose license is not that of the programs before it, one naming none
  counting as `Dual MIT/GPL`, and a license that is not a string are refused
  at the line of its function.
- **device**: `luaebpf run` of an XDP program that calls no kernel script, on
  a device whose name holds a dot, attaches the program and pins its link as
  `<program>-<device>-link` with the dot spelled `%`, since bpffs refuses a dot.
  The link `luaebpf.loader` opens at that pin, driven from `device.host.lua`,
  answers its program and `link` attaches it to the other end of the veth pair
  too, whose name holds no dot; `links.detach` of the pin takes it off the
  first device, whose pin is then removed, while the second keeps its program
  and its pin; and `luaebpf stop` then leaves no pin and no program on either.
- **links**: `links.attach` of `luaebpf.links`, driven from `links.host.lua`,
  puts three TC programs of an object at the ingress of a device and one at its
  egress, beside programs it attached there before. Each chain, read with
  `bpftool`, runs them in the order their file declares them: last with no
  place and with `"after"` alone, first with `"before"` alone, and right after
  or right before the program of the link a call names. `programs` answers no id
  and no object before the load, and after it the id each link's pin holds. An XDP program
  given a place is refused by its name, and the program before it stays
  attached under its pin, while the one after it is not attached. A program
  placed beside a run, by its root, goes before its first or after its last, and
  is refused at a hook where the run has none. Beside a run with links at both
  hooks, an object's programs at ingress and at egress go before its first or
  after its last on each hook's chain. Driven from `devices.host.lua`,
  `links.extend` puts a run's two programs on the other end of the veth pair,
  whose name holds a dot, in their file's order and before the program another
  run has there. It puts them on a third device too, after the first device has
  lost one of the two, by taking them from the device that holds both, and it
  puts a run of an XDP program and a TC one at egress on that third device. A
  call that names a device the run holds, a root with no run, or a second
  device that is absent leaves the run as it was. `links.leave` takes the run
  off two devices and leaves it on the other end of the pair, and refuses a
  device the run does not hold and the last one it holds. `links.detachall`
  takes the programs off and leaves the pins, which `links.pins` lists.
  `links.devices` refuses a link's pin named as a root. Skips where the kernel
  or the loader has no tcx.

The runtime cases load program files whose programs call the kernel Lua
runtime with bpftool, run them with `bpftool prog run` and start the runtime
they call with `lunatik run --context=softirq`; each skips where Lunatik is not
installed or the kernel publishes no BTF for the module whose kfunc its programs
call.

- **callback**: five XDP programs call one runtime, whose callback answers
  each by the argument it was handed: the name the program spelled reaches it
  with all eight bytes of a 64-bit argument, a call with no argument hands it
  an empty one, another argument reaches its rejection, two arguments arrive
  as two words in order, and calls in a loop whose bound the program computes
  reach it, their arguments written under the loop's iterator. The answer read before a test, as a number,
  compared by `==` with a number and by `<`, returned, negated, copied by `or`
  and tested where a join met it with another value, an argument that is not a
  number, a boolean or a runtime, a call from a function the program calls, a
  call from a program that declares no context, a runtime named by no script,
  one whose name the frame cannot hold, a call of the runtime itself and a
  method other than `run` are refused with their messages and lines. One
  runtime called from an XDP and a TC program names both kfuncs in the object,
  a function of the file named as the kfunc takes another name there, and the
  key a call stores reads back as the runtime's name from an object of either
  byte order, as `llvm-objdump` disassembles it. `luaebpf.compile`, called on the
  file again and again in one process, answers one object.
- **miss**: with no runtime of the name called the call answers `nil` and the
  program takes its nil branch; returned there it is the program's default
  verdict, and joined with `true` it tests false, so the branch holds the zero
  word `nil` is everywhere else. With the runtime up in softirq the same
  program returns the callback's verdict; `if not v`, `v ~= nil`, `v == nil`
  and `v = v or x` take the nil arm without the runtime and the number arm with
  it, as `if v` does; and a runtime in process context is not dispatched, which
  the module logs.
- **partition**: `examples/sniclassify/classify.c`'s shape as a TC program
  under `BPF_PROG_TEST_RUN`: two packets of a ClientHello make one call into
  Lua, the second decided from the hash map the program declares; the
  priority the callback set from its argument is what the map holds and what
  `ctx_out` carries; a SYN and an ICMP echo make no call and leave the map
  empty.
- **nobtf**: an object compiled with `LUAEBPF_DROP=ksyms`, which leaves the
  kfunc out of its `.ksyms` DATASEC, fails bpftool's load and `luaebpf run`
  with libbpf's warning naming the kfunc, the run leaving nothing behind; the
  same drop over a program with no call leaves the object loadable, and so it
  does over `divzero`'s programs, which may stop and name no kfunc. Compiled
  whole, the program deploys through `luaebpf run`, whose libbpf resolves the
  kfunc in the module's BTF, and answers its nil branch on the device.
- **report**: compiles only. `luaebpf` prints on stdout one line per call
  into the runtime, with its file, its line and the runtime's name, in the
  order it met them, over two programs of one file, and nothing for a program
  file with no call.
- **command**: luaebpf's own command, `luaebpf`, on a host without Lunatik,
  which the mount namespace of **standalone** stands for. A program file
  compiles into the object named after it, which loads and returns its verdict,
  or into the one `-o` or `--output` names, each call into a runtime a line on
  stdout, and one named `run` compiles as `./run` and after `--`. The command
  works on a directory whose name holds a single quote: the root the case runs
  its programs under has one in its name, and so has a directory that holds
  both a program file and the copy of luaebpf that compiles it. A refused
  program file, one that is not there, a `--btf` that is not there, a
  `--scripts` that lacks what the body requires and an `-o` that cannot be
  written exit 1 with their message and leave no object, and each wrong command
  line exits 2 with its message and the usage. Over the programs
  `luaebpf run` attached to a device, `luaebpf --errors <root>` prints
  nothing before a stop, then the count and the line of the place that stopped,
  1 and then 2, exits 1 saying it could not open the pins for a user who cannot
  read them, prints nothing for a program that stops nowhere, and exits 1 for
  that root once its pins are gone and for a directory that pins nothing.
  `luaebpf run` pins the maps and the link of the object the command compiled
  under its root and attaches it, and `luaebpf stop` has it off the device when
  it returns, though another pin holds the link, and leaves no root. An object
  of an XDP program and a TC one at each hook has all three attached and taken
  off, where `luaebpf.loader`'s libbpf has tcx, and so has one with several at a
  tcx hook, run and stopped with `CAP_SYS_ADMIN` out of the bounding set, which
  skips where `setpriv` does not drop it, and the stop of a root leaves the
  run whose root is under it. A run
  leaves no root and nothing on the device where the object is missing or
  rejected by the verifier, where the device is missing or takes the first
  program of the object and refuses the second, where the root's parent is
  missing, where `luaebpf.run` is given no device, which raises past the load,
  and where SIGINT, as from Ctrl-C, reaches the command between the pin of its
  maps and the attach. One that SIGKILL ends there leaves the maps it pinned
  and no link, and a stop takes them down with the root. A run over a root that
  holds pins exits 1 and leaves what runs there, and one over an empty
  directory takes it. A stop exits 1 for a directory of ordinary files, which
  it keeps, for an empty and a missing one, and for a user other than root, and
  goes on to the roots after one it refuses. With one descriptor free, where
  the pipe of a command takes two, `luaebpf.links.pins`, `luaebpf.stop` and
  `luaebpf.run` answer nil and that there are too many open files.
- **relink**: the calls of `luaebpf.loader` that read what a running script's
  links and maps are, `load` and `pin` of `luaebpf.pins`, which keep the maps
  its root pins and pin the ones a new object adds, and `links.update` of
  `luaebpf.links`, which gives its links the programs of that object, driven
  from `relink.host.lua` over a `luaebpf run` on the suite's device.
  `link:info` reads an XDP link's type and the program the device carries, and
  the link at each tcx hook its hook, `programs` reads each program's type
  and hook from its section, and `chain` reads at each tcx hook the program and
  the link its pin there holds; `map:info` of a pinned map answers what `maps`
  answers of its file, which lists the declared maps, `luaebpf_errors` and, as
  internal, the object's data. A load over a root that pins one of the object's
  two maps pins nothing and leaves the map its entry, and so does one the
  verifier refuses; a pin that differs from the declaration, in its type, its
  key, its value, its entries or its flags, is refused by that attribute, and a
  path that is no pin by the message of the open. An update gives an XDP link,
  and then the two tcx links at once, the new object's programs, which the
  device carries, each link keeping its id and the new XDP program reading the
  map the load kept; `pin` then pins the map the new object adds and the map of
  the counts and the lines of its places, and is refused, by the path, where
  the root pins the counts already. A list whose second link the kernel
  refuses, an XDP link given a TC program, gives the first link its old program
  back, also where an error ends the give-back. An error raised as the second
  update returns, as an interrupt's is, gives both links theirs back. A first
  link that refuses its old program, for which the driver stands in, is named
  in the message and keeps the new one. Every load, update and pin closes the
  descriptors it opened. A list whose second pin holds no link or whose second
  program the object lacks is refused before any link is updated, and `adopt`
  refuses a map under a name the object lacks. `openlink` and `openmap` of a
  path that pins nothing answer nil and a message, and so does `links.detach`
  of one and of a map's pin, which the kernel refuses as no link; `map:lookup`
  past a map's entries answers nil and the reason alone. A call given a link, a
  program or a map that is closed, or what is not one, raises, a link, a map
  and a loaded object's program and maps dropped open are closed by the
  collector, and `programs` and `pin` answer nil and a message where the
  process has no descriptor left. The tcx rows skip where the loader has no
  tcx.

One case reads the others rather than the compiler:

- **alone**: each `.sh` beside it but `run.sh`, `common.sh` and `lib.sh`, itself
  included, runs its lines through its first `source` in a scratch directory,
  where `lib.sh` is named as a file the directory does not hold, with a line
  after them that exits 0: each exits 1, and a case that sources nothing fails
  without running.

