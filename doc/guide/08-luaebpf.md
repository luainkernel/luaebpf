# Compiling Lua to eBPF

A program file is a Lua file whose functions become eBPF programs, which the kernel runs natively
on each packet a device receives or sends. `luaebpf` compiles it on the host, `luaebpf run`
attaches it, or `lunatik run --dev` where Lunatik's kernel scripts take part, and a map it declares
is shared with them. This page is for the author of a program file, who knows Lua: what a program
computes, when it stops and when it is refused. [Lua to eBPF by example](09-luaebpf-by-example.md)
lists what each construct compiles to, and how the compiler is built is in its [design
notes](../design/luaebpf/compiler.md).

## A first program

This program counts the IPv4 packets that reach a device, by protocol, in a map a kernel script
reads.

`protocols.bpf.lua`:

```Lua
local map     = require("bpf.map")
local xdp     = require("bpf.xdp")
local struct  = require("struct")
local vmlinux = require("bpf.vmlinux")
local action  = require("linux.xdp").action
local eth     = require("linux.eth")

local ethhdr = struct(vmlinux.layout("ethhdr"))
local iphdr  = struct(vmlinux.layout("iphdr"))

local counts = map.array("counts", {key = "I4", value = "I8", entries = 256})

return xdp.program(function(ctx)
	local p = ctx:packet()
	local frame = ethhdr:view(p, 0)
	if frame.h_proto == eth.proto.IP then
		local ip = iphdr:view(p, eth.HLEN)
		local protocol = ip.protocol
		local n = counts[protocol]
		if n then
			counts[protocol] = n + 1
		end
	end
	return action.PASS
end, {default = action.PASS})
```

The file has two parts. Its body, every line outside the function, runs once, on the host, when
the file is compiled: it reads the kernel's Ethernet and IPv4 headers from its BTF, declares the map
`counts` and the program, with the verdict a `return` with no value gives. The function is the
program: it is compiled to eBPF and runs in the kernel on each packet, and reads the headers' fields
by name, each where the kernel's struct puts it ([The packet](#the-packet)). It returns `XDP_PASS`,
so every packet it can read goes on to the network stack.

Compile it into place and attach it to a device:

```Shell
sudo luaebpf -o /usr/local/lib/bpf/luaebpf/protocols.bpf.o protocols.bpf.lua
sudo lunatik run --dev=eth0 protocols
```

`lunatik run` creates the map and pins it at `/sys/fs/bpf/lunatik/protocols/counts`, where a
kernel script opens it with the kernel's `bpf.map`. `lunatik -e` runs one such chunk, which prints
the TCP and the UDP packets counted so far:

```Shell
sudo lunatik -e 'local map = require("bpf.map")
local ipproto = require("linux.socket").ipproto
local counts <close> = map.array("/sys/fs/bpf/lunatik/protocols/counts", "I4", "I8")
return counts[ipproto.TCP], counts[ipproto.UDP]'
```

A frame that says IPv4 but is too short to hold the IPv4 header's protocol stops the program at the
read of `ip.protocol`, which returns `XDP_ABORTED`, so the frame is dropped and nothing is counted,
logs `protocols.bpf.lua:18: out of bounds` to the kernel's trace ring, which
`sudo bpftool prog tracelog` prints, and counts the stop at that line, which
`sudo luaebpf --errors /sys/fs/bpf/lunatik/protocols` reports
([When a program cannot be compiled or computed](#when-a-program-cannot-be-compiled-or-computed)).
The lookup and the update are two steps, so two CPUs that count the same protocol at once can lose
one of the increments; a `percpu_array` or a `percpu_hash` counts with none lost ([Maps](#maps)).

```Shell
sudo lunatik stop protocols
```

On a host with no Lunatik, `luaebpf run` attaches the same object and `luaebpf stop` takes it down
([Running a program without Lunatik](#running-a-program-without-lunatik)).

## What a program returns

```
                       a packet on eth0
                              |
                              v
  +------------------------------------+     +----------------------------+
  | the program, eBPF, in the kernel   |     | a kernel script, Lua       |
  |   p = ctx:packet()   the bytes     |     |                            |
  |   n = counts[k]      a lookup      | map |   counts[k] reads what     |
  |   counts[k] = n + 1  an update ----+-----+-> the program wrote        |
  |   return action.PASS               |     |                            |
  +-----------------+------------------+     +----------------------------+
                    |
                    | the verdict, an action of its program type
                    v
  XDP  PASS DROP TX REDIRECT ABORTED act as named
  TC   OK SHOT REDIRECT act as named; the rest of linux.tc.action
       decides nothing, and the packet goes on

  where the program computes a value that is no action, and where
  Lua would raise, at a read past the packet or x // 0, the
  program stops: its error verdict, where it names none XDP_ABORTED
  in XDP and TC_ACT_SHOT in TC, either one dropping the packet;
  where it returns no value, its default verdict
```

A program returns its verdict, which tells the kernel what to do with the packet: a value of
`linux.xdp.action` in an XDP program, of `linux.tc.action` in a TC one, the values a kernel script's
callback returns on the same hook.

* In an XDP program, `PASS`, `DROP`, `TX`, `REDIRECT` and `ABORTED` act as the kernel defines
  them.
* In a TC program, `OK` lets the packet go on, `SHOT` drops it and `REDIRECT` redirects it. The
  rest of `linux.tc.action` decides nothing: `UNSPEC` hands the packet to the next TC program on the
  device, and every other action skips those programs; either way the packet then goes on, through
  the device's tc filters if it has any.
* A value the program computes that is none of these, `return v` where `v` is a byte past 4 in
  an XDP program, stops the program, as the kernel's Lua answers a callback returning it with the
  hook's fallback, the answer it gives a callback that raised. One the compiler knows is refused,
  "the verdict 11 is not an XDP action", and so is a boolean, which no action is: `return
  ip.protocol == ipproto.TCP` gives "the verdict may be a boolean here; return an action".

A `return` with no value, or with `nil`, returns the default verdict. A verdict that may be nil is
refused: "the verdict may be nil here; test it first". The constructor names the default verdict,
an action, and a constructor that names none is refused at the line of the program's function:

```Lua
return xdp.program(filter, {default = action.DROP})
```

A program that stops, where Lua would raise, where the verdict it computed is no action or where a
`for` outruns the budget the kernel gives it, returns its error verdict, which the constructor names
as `error`, an action of the program's type. A program that names none returns `XDP_ABORTED` in
XDP, the kernel's verdict for a program error, which drops the packet and, in the generic path and
in most drivers, fires the tracepoint `xdp:xdp_exception`, and `TC_ACT_SHOT` in TC, whose type has
no such verdict, which drops the packet. A program that must let a packet through where it stops,
as a filter that is to fail open, names the action that does:

```Lua
return xdp.program(filter, {default = action.DROP, error = action.PASS})
```

A stop that is to return the default names the same action in both,
`{default = action.PASS, error = action.PASS}`. The verdict is the program's, so two programs of one
file may name two, and a function both call stops each with its own. A stop returns at once and
undoes nothing: what the program wrote before it, a map entry or `skb:priority`, stays written, and
the packet goes on with it under a verdict that lets it. The kernel fires the tracepoint for the
verdict `XDP_ABORTED`, and for an `XDP_TX` or an `XDP_REDIRECT` it fails to carry out, so the stops
of an XDP program whose error verdict is another action are not read there, but in the trace ring
and with `luaebpf --errors`. A default or an error verdict that is not an action
is refused: "xdp.program's default verdict is not an XDP action", "tc.program's error verdict is
not a TC action". A value the program computes reaches a kernel script through a map, or as the
argument of a [call into a runtime](#calls-into-a-kernel-lua-runtime), not through the verdict.

## When a program cannot be compiled or computed

```
  filter.bpf.lua           filter.bpf.o             a packet
        |                        |                        |
        | luaebpf                | lunatik run --dev      | on the device
        v                        v                        v
  REFUSED                  REFUSED AT LOAD          STOPS
  luaebpf: file:line:      the verifier log,        its error verdict,
  reason; exit 1, no       which quotes the Lua     XDP_ABORTED or
  object written           line; exit 1, nothing    TC_ACT_SHOT where it
                           attached                 names none, which drop
                                                    the packet;
                                                    file:line: reason goes
                                                    to the trace ring, and
                                                    the stop is counted at
                                                    that line

  what the subset does     a program past the       where Lua would raise:
  not compile, and a       limits of the verifier,  x // 0, a read past
  value the compiler       most often a loop of     the packet, an update
  sees is wrong            many passes              the map refuses; and
                                                    a loop past the budget
                                                    the kernel gives it
```

Where Lua would raise an error, and where the part of Lua the compiler takes ends, a program file
fails in one of three places.

* **Refused.** `luaebpf` prints `luaebpf: <file>:<line>: <reason>`, exits 1 and writes no
  object. What the subset does not compile is refused, and so is an operation the compiler can see
  is wrong because it knows the value: a `for` step of 0, a map key or value its spec cannot pack,
  a `skb:mark` or `skb:priority` outside 0 to `U32_MAX`, the largest value of the fields' `__u32`, a
  verdict that is no action of its program type, the default and the error verdict a constructor
  names among them.
* **Refused at load.** The kernel's verifier checks the object again when `luaebpf run` or
  `lunatik run` loads it. A program past the verifier's limits, most often a loop of many passes,
  is refused there: the command prints the verifier's log, which quotes the Lua lines, exits 1 and
  leaves nothing attached. A call into a runtime whose module carries no BTF is refused there too, by libbpf,
  whose warning names the kfunc
  ([Calls into a kernel Lua runtime](#calls-into-a-kernel-lua-runtime)), and so are a program that
  may stop and one that calls into a runtime under a license the kernel does not count as
  GPL-compatible ([The license](#the-license)).
* **Stops.** In the kernel, on a packet, the program returns at once its error verdict,
  `XDP_ABORTED` in XDP or `TC_ACT_SHOT` in TC where it names none, which drop the packet, logs the
  error the kernel's Lua raises there and counts the stop at its line; a tracer reads the stops of
  an XDP program that returns `XDP_ABORTED` at the tracepoint `xdp:xdp_exception` too. A program
  stops
  at a read past the packet, a division or a modulo by 0, a `for` step of 0 it computed, a `for`
  whose passes outrun the budget the kernel gives it, a map key or value its spec cannot pack, a
  map update or delete the map refuses, a `skb:mark` or `skb:priority` it computed outside 0 to
  `U32_MAX`, a
  verdict it computed that is no action of its program type, and in a function it called that
  stops. A division by a 0 the
  compiler knows is not refused: the program stops on every packet that reaches it.

A stop logs `<file>:<line>: <reason>`, the file and the line of the check that stopped it, as a
refusal names them, and the reason the kernel's Lua raises there: "attempt to divide by zero",
"attempt to perform 'n%0'", "'for' step is zero", "out of bounds" for a read past the packet and
for a `skb:mark` or `skb:priority` outside 0 to `U32_MAX`, as the kernel's `data` and `skb`
objects raise it,
`string.pack`'s "unsigned overflow" or "integer overflow" for a map key or value its spec cannot
pack, and "invalid action" for a verdict that is no action, as the kernel logs a callback's. A map
update or delete the map refuses names the map and the write, "the map 'flows' refused the
update", since only the kernel knows its errno, and a `for` past the kernel's budget, which Lua
would run to its end, logs "'for' outruns the budget the kernel gives it". A stop in a function the
program calls is logged at the callee's line, and its callers log nothing.

```
$ sudo bpftool prog tracelog
          <idle>-0       [002] ..s21  4021.374508: bpf_trace_printk: protocols.bpf.lua:18: out of bounds
```

The line goes to the kernel's trace ring through `bpf_trace_printk`, not to the kernel log a kernel
script's callback writes its error to: `bpftool prog tracelog` prints the ring as it fills, as
`/sys/kernel/tracing/trace_pipe` does, and the file is named as `luaebpf` was given it, or by its name
alone under [`--strip`](#the-command). The
helper limits nothing, so the program does, as the kernel's own log does: ten lines every five
seconds at most, `DEFAULT_RATELIMIT_BURST` lines every `DEFAULT_RATELIMIT_INTERVAL` jiffies, counted
for all the programs of an object together, so a program that stops on every packet logs the first
ten of each five seconds. The CPUs share the count without a lock, and stops that race on several
of them may each pass it.

A stop is also counted as an error of the program, at its place, the line it logs, `<file>:<line>:
<reason>`: two checks of one line that stop for one reason are one place, and a function two
programs of the file call is one place for both. `luaebpf --errors <root>`, the directory the
program's pins live in, the one `luaebpf run` was given or, for a program `lunatik run` attached,
`/sys/fs/bpf/lunatik/<script>`, prints a line for each place the program stopped at, the count, a
space and the line, as `uniq -c` counts the lines of the trace ring, in the order the compiler met
the places, and nothing for a program that has not stopped:

```
$ sudo luaebpf --errors /sys/fs/bpf/lunatik/protocols
3 protocols.bpf.lua:18: out of bounds
```

The count takes every stop, those the rate limit keeps out of the trace ring among them, on every
CPU, and lasts while the program runs: each run starts it at zero, as a replacement of its object
does, and `luaebpf stop` or `lunatik stop` takes it down with the program. The trace ring says when
a stop happened and on which CPU, and laps; the count says how many there were. The object keeps
the counts in a map of its own, `luaebpf_errors`, an entry per place and CPU, which the run pins
beside the maps the file declares, at `<root>/luaebpf_errors`, and the lines of the places beside
it, at `luaebpf_errors-lines`, so a map of the file cannot take that name: "'luaebpf_errors' is the
map a program's errors are counted in". A program that may stop nowhere declares neither. A stop
costs a lookup of its place's entry and an add before its line is logged; where the program does
not stop, nothing changes.

## The Lua a program may use

A compiled function computes what the kernel's Lua computes, or stops, or is refused. "Stops"
means the program returns its error verdict, `XDP_ABORTED` or `TC_ACT_SHOT`, which drop the packet,
where it names none; "refused" means
`luaebpf` refuses the file at that line. Each construct links to its listing.

| You write | The program gives | It stops when | It is refused when |
|-----------|-------------------|---------------|--------------------|
| [`a // b`, `a / b`](09-luaebpf-by-example.md#floor-division-and-modulo) | the quotient, rounded towards minus infinity: `-7 // 2` is `-4` | `b` is 0 | an operand is not a number |
| [`a % b`](09-luaebpf-by-example.md#floor-division-and-modulo) | the remainder, with the sign of `b`: `-7 % 2` is `1` | `b` is 0 | an operand is not a number |
| [`a + b`, `a - b`, `a * b`, `-a`](09-luaebpf-by-example.md#arithmetic) | the result, wrapped around 64 bits: `math.maxinteger + 1` is `math.mininteger` | never | an operand is not a number |
| [`a & b`, `a \| b`, `a ~ b`, `~a`](09-luaebpf-by-example.md#arithmetic) | the bits, over 64 bits | never | an operand is not a number |
| [`a << n`, `a >> n`](09-luaebpf-by-example.md#shifts) | a logical shift; `n` of 64 or more gives 0, a negative `n` shifts the other way: `3 << -1` is `1` | never | an operand is not a number |
| [`a < b`, `a <= b`, `a > b`, `a >= b`](09-luaebpf-by-example.md#comparisons-and-truth) | a signed comparison: `-1 < 1` is `true` | never | an operand is not a number |
| [`a == b`, `a ~= b`](09-luaebpf-by-example.md#comparisons-and-truth) | `false` between values of two types | never | an operand may hold two types, a number on one path and nil on another |
| [`if v then`, `and`, `or`, `not`](09-luaebpf-by-example.md#comparisons-and-truth) | `0` is true; only `nil` and `false` are false | never | `v` may be a number on one path and nil or a boolean on another |
| [`t.x`, `t[1]`, `t` a table of the body](09-luaebpf-by-example.md#values-of-the-body) | the value the body left there | never | the index is computed; `#t`; a write to `t` |
| [`for i = a, b, s do`](09-luaebpf-by-example.md#loops) | the passes Lua makes | `s` is 0; a bound or a step is computed, and the passes outrun the kernel's budget ([Loops](#loops)) | `s` is a known 0 |
| [`goto continue`](09-luaebpf-by-example.md#goto) | a jump to the label | never | the label is above the `goto` |
| [`local v = f(x)`](09-luaebpf-by-example.md#calls) | the value `f` returns | `f` stops | [Calls](#calls) says |
| [`return f(x)`](09-luaebpf-by-example.md#calls) | | | always: a tail call |
| [`local v = limits:run(a, b)`, `limits` a runtime the body named](09-luaebpf-by-example.md#calls-into-a-kernel-lua-runtime) | the verdict the runtime's callback returns, or nil | never | an argument is not a number; the call is in a function the program calls; `limits(a)`; another method |
| [`if v then`, `v == nil`, `v` what `limits:run` answered](09-luaebpf-by-example.md#calls-into-a-kernel-lua-runtime) | the branch Lua takes: `v` is the verdict on one, nil on the other | never | `v` is used before one of these tests reads it; `v` is the answer on one path and another value on another |
| [`p:getuint16(n)` and the other reads](09-luaebpf-by-example.md#the-packet) | the bytes at `n`, in the kernel's byte order | the read passes the end of the packet | [The packet](#the-packet) says |
| [`#p`](09-luaebpf-by-example.md#the-packet) | the length of the packet | never | never |
| [`codec:view(p, at)`](09-luaebpf-by-example.md#views) | the struct the codec lays out, as it lies in `p` from `at` | never | `p` is not the packet; `at` is not a number; another method of the codec |
| [`h.field`, `h` a view](09-luaebpf-by-example.md#views) | the field at `at` plus its offset, most significant byte first where the layout marks it `bigendian`, or the bitfield taken out of its load | the read passes the end of the packet | the field does not exist; a write; `h` is passed to a function or returned |
| [`skb:data()`](09-luaebpf-by-example.md#the-context) | the whole packet, linear or not | never | a layer is given |
| [`skb:mark(v)`](09-luaebpf-by-example.md#the-context) | `v`, stored as the packet's mark | `v` is outside 0 to `U32_MAX` | a known `v` is outside it |
| [`skb:priority(v)`](09-luaebpf-by-example.md#the-context) | `v`, stored as the packet's priority | `v` is outside 0 to `U32_MAX` | a known `v` is outside it |
| [`skb:vlan()`](09-luaebpf-by-example.md#the-context) | the ID of the VLAN tag the skb carries, 0 to 4095, or nil where it carries none | never | never |
| [`if v then`, `v == nil`, `v` what `skb:vlan()` answered](09-luaebpf-by-example.md#the-context) | the branch Lua takes: `v` is the ID on one, an ID of 0 among them, nil on the other | never | `v` is used before one of these tests reads it; `v` is the answer on one path and another value on another |
| [`skb:vlan(nil)`](09-luaebpf-by-example.md#the-context) | the tag the skb carries taken out: `true` where the kernel took the step, a frame with no tag included, `false` where it refused it | never | it is given anything but one nil the compiler holds |
| [`m[k]`](09-luaebpf-by-example.md#maps) | the value, or nil | `k` does not fit the key's spec | a known `k` does not fit it; the value is used before `if v then` tests it |
| [`m[k] = v`, `m[k] = nil`](09-luaebpf-by-example.md#maps) | the entry inserted or replaced, or deleted | the map refuses; `k` or `v` does not fit its spec | a known `k` or `v` does not fit it |
| [`m[{len = 32, addr = addr}]`, `m` an `lpm_trie`](09-luaebpf-by-example.md#a-struct-key) | the value of the longest prefix the map holds that contains the address, no longer than `len`, or nil | a field does not fit its width and sign | as `m[k]` keyed by a `struct` is |
| [`m[{saddr = saddr, dport = dport}]`, `m` keyed by a `struct`](09-luaebpf-by-example.md#a-struct-key) | the key `codec:pack` writes for the same fields, as `m[k]` takes it | a field does not fit its width and sign | a field is missing or the codec lacks it; a known field does not fit; the key is an integer |
| [`local flow = {proto = proto}`, then `flow.dport = dport`](09-luaebpf-by-example.md#a-struct-key) | a key of a map keyed by a `struct`, or a record of a queue of one, its fields given by name | never | a field is given by index or a computed name, or is not a number; `flow` is used other than as a map's key or a push's value, or copied into another local |
| [`q:push(n)`, `q:push({port = port, length = length})`, `q` a queue](09-luaebpf-by-example.md#queues) | `true` with the record queued, or `false` where it is not, as where the queue is full | `n` does not fit its spec, or a field its width and sign | the push takes no value or more than one; `n` is not a number, or the value of a `struct` spec not a table the function builds; a field is missing or the codec lacks it; a known value does not fit; a field's offset is not a multiple of its width; `q[k]`, `q[k] = v`, another method |
| [`v.field`, `v` a struct value](09-luaebpf-by-example.md#maps) | the field, or the bitfield taken out of its load | never | the field does not exist; a write |
| [`linux.time(clock.MONOTONIC)`](09-luaebpf-by-example.md#the-time) | the kernel's monotonic clock, in nanoseconds ([The time](#the-time)) | never | no argument; another clock, or one the program computes; a call in the body |
| [`return v`, the verdict](09-luaebpf-by-example.md#the-verdict) | `v`, an action of the program's type | `v` is no action of it | `v` may be nil or a boolean; a known `v` is no action |

Besides what the table refuses, these are refused: a table constructor but as the key of a map
keyed by a `struct` or the value of a push, `..`, a closure, an assignment to an upvalue or a global, a write to a table
that is not a map, a generic `for`, `while`, `repeat`, a vararg function and a to-be-closed variable.
So is a function with a jump that spans more instructions than a jump's offset holds, at the line the
function is defined at.
The offset is the `off` of `struct bpf_insn`, an `s16` on every architecture
([the instruction set](https://www.kernel.org/doc/html/latest/bpf/standardization/instruction-set.html)),
so a jump reaches `S16_MAX` instructions ahead, the bound the compiler reads from `linux.limits`. A
read of the packet compiles to some fifty instructions, so one function of eleven hundred reads is
refused. Moved in part to a function it calls, it compiles, since each function is compiled apart,
with jumps of its own.
[Messages](#messages) lists what each refusal says.

## The packet

A program's argument is its context, which offers the methods of the kernel's own object for the
hook, and opens the packet:

| Program | The context offers |
|---------|--------------------|
| XDP | `ctx:packet()`, the packet; `ctx:ingress()`, the index of the device it arrived on; `ctx:queue()`, the receive queue it arrived in |
| TC | `skb:data()`, the packet; `#skb`, its length; `skb:ifindex()`, the index of its device; `skb:hash()`, its flow hash; `skb:mark()`, its mark, which `skb:mark(v)` sets and returns; `skb:priority()`, its priority, which `skb:priority(v)` sets and returns; `skb:vlan()`, the ID of the VLAN tag it carries, or nil; `skb:vlan(nil)`, which takes that tag out |

Any other method is refused: `skb:connmark()` gives "the context has no method 'connmark'". The packet
is a read-only view of its bytes, with the reads of the kernel's `data` object. An offset counts
from 0, the first byte of the Ethernet header. On TC the packet is the whole skb, the bytes past
its linear head included, as the kernel's `skb:data()` reads it in a tc callback: a segment the
host sends carries its payload there, and `#p` is `#skb`.

| Method | Reads |
|--------|-------|
| `p:getbyte(n)`, `p:getuint8(n)` | 1 byte, unsigned |
| `p:getint8(n)` | 1 byte, signed |
| `p:getuint16(n)`, `p:getint16(n)` | 2 bytes, unsigned or signed |
| `p:getuint32(n)`, `p:getint32(n)` | 4 bytes, unsigned or signed |
| `p:getint64(n)` | 8 bytes, signed |
| `#p` | the length of the packet |

A read wider than a byte is in the byte order of the kernel, as the kernel's `data` object reads
it: little-endian on x86 and arm64, where `p:getuint16(16)` of an IPv4 header whose total length
is 28 gives 7168. A header's field is read by name, in the order the kernel keeps it, through a
view of the kernel's own struct:

```Lua
local struct  = require("struct")
local vmlinux = require("bpf.vmlinux")
local eth     = require("linux.eth")

local iphdr = struct(vmlinux.layout("iphdr")) -- in the body

local ip = iphdr:view(p, eth.HLEN) -- in the function
local length = ip.tot_len --> 28
```

The body builds a `struct` codec of the struct `bpf.vmlinux.layout` reads from the kernel's
BTF, and `codec:view(p, at)` is that struct as it lies in the packet from `at`. Each field read
is one read of the packet at `at` plus the field's offset, of its width and sign: a field the
layout marks `bigendian`, as it marks a `__be16`, reads most significant byte first, so
`ip.tot_len` is 28 on every kernel, and a bitfield, `ip.ihl`, is taken out of the load that covers
it. The offset may be one the program computes: the TCP header past the options of an IPv4 one
is `tcphdr:view(p, eth.HLEN + ip.ihl * 4)`. A field read past the end of the packet stops the
program at that field, and on a kernel without efficient unaligned access an XDP field wider than a
byte, or a bitfield whose load is, is refused as a read is. A view is read in the function that
made it: one passed to a function is refused, "argument #1 is a view, and a compiled call passes
numbers and packets", and so is a field the layout lacks, "a view has no field 'flags'".

A read that passes the end of the packet stops the program, and so does an XDP read that starts
past byte 65535 less its width. There is no `getuint64`, since a Lua integer is signed, and no
write: "the packet has no method 'setbyte'". The bounds of the packet are not numbers:
`ctx.data_end - ctx.data` is refused, "'data_end' is a packet bound, not a number; '#' on the
packet is its length". On a kernel without efficient unaligned access, an XDP read wider than a
byte is refused (#2047): "'getuint16' reads more than a byte, and this kernel lacks efficient
unaligned access"; a TC read is not, since it copies its bytes before it reads them.
`skb:data(layer)` is refused: "'data' with a layer is not compiled yet".

The kernel keeps a frame's VLAN tag in the skb and not in the packet's bytes, so `skb:vlan()` is what
tells a tagged frame from the same frame without its tag. The program tests what it answers before it
uses it, with `if v then`, `if not v then`, `v == nil` or `v ~= nil`, and a tag of ID 0, which gives a
frame a priority and no VLAN, is a tag:

```Lua
local id = skb:vlan()
if id and id == 10 then return action.SHOT end
```

* At the ingress of a device, the tag is the frame's first, which the kernel or the device took out
  before the program runs. A second tag stays in the bytes, where `skb:data()` reads it.
* At the egress, with `{egress = true}`, it is the tag a VLAN device such as `eth0.10` left in the skb
  for the device under it, where the program runs, to insert.

`skb:vlan(nil)` takes out the tag `skb:vlan()` reads, a step the `skb:vlan()` of a kernel script does
not take. A second tag in the bytes takes its place, so that `skb:vlan()` reads it afterwards, and
`skb:data()` and `#skb` are the frame as it then stands, read through a proxy taken before the step
too. Where `skb:mark(v)` answers the value it wrote, `skb:vlan(nil)` answers a boolean, because it can
fail: `true` where the kernel took the step, a frame with no tag included, and `false` where the
kernel refused it, after which the program goes on. A refused step may already have taken the first
tag, which the kernel clears before it reads the next one from the bytes, so a program names a verdict
for `false` rather than hand the frame on as untouched:

```Lua
local TAGS <const> = 2 -- the tags this program takes out at most

for _ = 1, TAGS do
	if not skb:vlan() then break end
	if not skb:vlan(nil) then return action.SHOT end
end
```

At the ingress, a frame whose only tag is taken out goes to the port and no longer to its VLAN device.
At the egress, the tag taken out is the one a VLAN device left in the skb; where the skb carries none and
the frame's EtherType is a tag's, the kernel takes out the tag in its bytes.

## Maps

The body declares a map with `bpf.map`: `map.hash(name, spec)`, `map.array(name, spec)`,
`map.lru_hash(name, spec)`, `map.percpu_hash(name, spec)`, `map.percpu_array(name, spec)`,
`map.lpm_trie(name, spec)` or `map.queue(name, spec)`, whose spec has no key ([below](#queues)). The
spec is `{key = ..., value = ..., entries = ...}`: the key is a `string.pack` format of one integer, four bytes wide in an array, or, in a hash, an LRU hash or a
per-CPU hash, a `struct` codec, the only key an `lpm_trie` takes, the value one of those or a
`struct` codec, each in the kernel's byte order but for a field the codec's layout marks
`bigendian`, and `entries` the map's capacity. `lunatik run` creates the map and pins it at
`/sys/fs/bpf/lunatik/<script>/<name>`, where a kernel script opens it with the constructor of the
same name of the kernel's `bpf.map`, which takes the path and the two specs:
`map.hash(path, "I4", "I8")`, or `map.hash(path, tuple, "I8")` for a map keyed by the codec `tuple`,
which that script keys by a table of the codec's fields, as a compiled function does.
A map takes any name but `luaebpf_errors`, which the compiler gives the map it counts the errors in
([When a program cannot be compiled or computed](#when-a-program-cannot-be-compiled-or-computed)).

In a compiled function a map reads as a table.

* `m[k]` is the value, or nil. The value is used only after `if v then`, or `if not v then`,
  tests it; any other use is refused: "'flows' may be nil here; test it first". A lookup in an
  array within its entries always finds a value, 0 where nothing was written.
* `m[k] = v` inserts or replaces the entry, and `m[k] = nil` deletes it; deleting a key the map
  does not hold is not an error.
* A key or a value its spec cannot pack stops the program, and so does an update or a delete the
  map refuses: an update of a full hash map or `lpm_trie`, a prefix longer than its address, an
  index past an array's entries, a delete from an array. One the compiler knows is refused: "the map
  key -1 does not fit 'I4'".
* A map keyed by a `struct` codec takes as its key a table the function builds, giving each field
  of the codec's layout by name, in the constructor or by assignment, a number each. Its bytes are
  those `codec:pack` writes for the same values: each field at its offset, which need not be aligned
  to its width, in the kernel's byte order, most significant byte first where the layout marks it
  `bigendian`, and zero between the fields and over the layout's bitfields, which `codec:pack` does
  not pack. Each field is 1, 2, 4 or 8 bytes wide.
* A `struct` value is read-only and read by field name, `v.ttl`, as its codec decodes it: a field
  the layout marks `bigendian`, as `bpf.vmlinux.layout` marks a `__be16`, reads most
  significant byte first, so `v.tot_len` of an IPv4 header whose total length is 28 is 28, and a
  bitfield the layout lists, `v.ihl`, is taken out of the load that covers it, as the codec's view
  takes it. A field wider than a byte, or a bitfield whose load is, is refused on a kernel without
  efficient unaligned access, as a packet read is.

This program keeps a count per TCP flow:

```Lua
local map     = require("bpf.map")
local struct  = require("struct")
local vmlinux = require("bpf.vmlinux")
local xdp     = require("bpf.xdp")
local action  = require("linux.xdp").action
local eth     = require("linux.eth")

local IHL   <const> = 4  -- bytes in a unit of ihl
local SADDR <const> = 26 -- the IPv4 addresses, past the Ethernet header
local DADDR <const> = 30

local iphdr  = struct(vmlinux.layout("iphdr"))
local tcphdr = struct(vmlinux.layout("tcphdr"))
local tuple  = struct{size = 16, fields = {
	{name = "saddr", offset = 0, size = 4, signed = false},
	{name = "daddr", offset = 4, size = 4, signed = false},
	{name = "sport", offset = 8, size = 2, signed = false, bigendian = true},
	{name = "dport", offset = 10, size = 2, signed = false, bigendian = true},
	{name = "proto", offset = 12, size = 1, signed = false},
}}

local flows = map.lru_hash("flows", {key = tuple, value = "I8", entries = 65536})

return xdp.program(function(ctx)
	local packet = ctx:packet()
	local ip = iphdr:view(packet, eth.HLEN)
	local tcp = tcphdr:view(packet, eth.HLEN + ip.ihl * IHL)
	local flow = {saddr = packet:getuint32(SADDR), daddr = packet:getuint32(DADDR), proto = ip.protocol}
	flow.sport = tcp.source
	flow.dport = tcp.dest
	flows[flow] = (flows[flow] or 0) + 1
	return action.PASS
end, {default = action.PASS})
```

A kernel script reads the same entries through `map.lru_hash(path, tuple, "I8")`, keyed by a table
of the same fields, and a program on the host writes one with the bytes `tuple:pack` gives. A field
the program computes outside its width and sign stops the program with `string.pack`'s "unsigned
overflow" or "integer overflow". The table is a key, or a [queue](#queues)'s record, and nothing
else: it is given every field of the layout on every path to its use, by name, it is used where its
constructor built it and not through a copy, and any other use is refused, each at its line with a
message of [Messages](#messages). Each field it is given takes a word of the function's stack, and the key's
bytes take its size below them while the map's helper reads them.

A longest-prefix-match map, `lpm_trie`, holds a value per network, and a program looks an address up
in it. Its key is a `struct` codec of the kernel's layout: four bytes that hold the prefix's length in
bits, in the kernel's byte order, then the address, most significant byte first. This program,
`blocklist.bpf.lua`, returns the verdict its map holds for the network an IPv4 packet comes from:

```Lua
local map     = require("bpf.map")
local struct  = require("struct")
local vmlinux = require("bpf.vmlinux")
local xdp     = require("bpf.xdp")
local action  = require("linux.xdp").action
local eth     = require("linux.eth")

local SADDR <const> = eth.HLEN + 12 -- the source address of an IPv4 header

local ethhdr = struct(vmlinux.layout("ethhdr"))
local address = struct{size = 4, fields = {
	{name = "addr", offset = 0, size = 4, signed = false, bigendian = true},
}}
local prefix = struct{size = 8, fields = {
	{name = "len", offset = 0, size = 4, signed = false},
	{name = "addr", offset = 4, size = 4, signed = false, bigendian = true},
}}

local networks = map.lpm_trie("networks", {key = prefix, value = "I4", entries = 100000})

return xdp.program(function(ctx)
	local packet = ctx:packet()
	if ethhdr:view(packet, 0).h_proto == eth.proto.IP then
		local source = address:view(packet, SADDR)
		return networks[{len = 32, addr = source.addr}] or action.PASS
	end
	return action.PASS
end, {default = action.PASS})
```

A kernel script, with the same codec `prefix`, fills it, and changes it while the program runs:

```Lua
local networks <close> = map.lpm_trie("/sys/fs/bpf/lunatik/blocklist/networks", prefix, "I4")
networks[{len = 16, addr = 0xc0000000}] = action.DROP -- 192.0.0.0/16
networks[{len = 24, addr = 0xc0000200}] = action.PASS -- 192.0.2.0/24, let through
networks[{len = 24, addr = 0xc0000200}] = nil         -- and removed
```

* `m[k]` is the value of the longest prefix that contains the key's address: with both networks above,
  `PASS` for 192.0.2.1 and `DROP` for 192.0.3.1, and nil for 198.51.100.1, which neither contains.
  The key's own length bounds the answer, so a program gives the whole address, 32 bits for IPv4 and
  128 for IPv6.
* `m[k] = v` adds or replaces the prefix `k` itself, and `m[k] = nil` deletes it and no other.
* `entries` counts prefixes. The kernel takes memory for each as it is added, so an update stops the
  program too where it has none to give. A lookup visits at most 33 entries for IPv4 and 129 for IPv6,
  one per length, however many the map holds.
* An IPv6 key is 20 bytes, its address in two fields of eight, `hi` at offset 4 and `lo` at offset 12,
  each `signed` and `bigendian`, and a program reads both from the packet through a view of a codec
  that lays them out at 0 and 8: `networks[{len = 128, hi = source.hi, lo = source.lo}]`.
* A key of one integer is refused, since the kernel's byte order would decide which half of it is the
  length, and so is a codec outside the bytes the kernel takes: "a longest-prefix-match map is keyed by a
  struct codec of 5 to 260 bytes".

A per-CPU map, `percpu_hash` or `percpu_array`, holds a value for each CPU under one key, and a
compiled function reaches the value of the CPU it runs on alone:

* `m[k]` is that CPU's value, and `m[k] = v` writes it and no other. A key a `percpu_hash` does
  not hold is inserted with `v` on that CPU and 0 on every other.
* `m[k] = nil` deletes the key from every CPU of a `percpu_hash`, and stops the program on a
  `percpu_array`, as on an array.
* A count loses no add: XDP and TC run with bottom halves off, so no other run of the program
  reaches the CPU's value between the lookup and the update. A `PREEMPT_RT` kernel from v6.18
  without `PREEMPT_RT_NEEDS_BH_LOCK`, its default, is the exception: there two runs on one CPU may
  interleave between the lookup and the update, and an add may be lost.

```Lua
local counts = map.percpu_hash("counts", {key = "I4", value = "I8", entries = 1024})

-- in the compiled function, k the key it counts under
counts[k] = (counts[k] or 0) + 1
```

A reader sums each CPU's value under the key, which `bpftool map lookup` prints one by one. The
kernel's `bpf.map` has no constructor of either name, so a kernel script does not open a per-CPU map.

### Queues

A queue, `map.queue(name, {value = ..., entries = ...})`, hands a kernel script a stream of records
without a call into Lua for each. A compiled function appends one with `q:push(value)`, and a kernel
script pops them, first in first out:

```Lua
local event = struct{size = 8, fields = {
	{name = "port", offset = 0, size = 2, signed = false},
	{name = "length", offset = 4, size = 4, signed = false},
}}

local events = map.queue("events", {value = event, entries = 1024})
local drops  = map.array("drops", {key = "I4", value = "I8", entries = 1})

-- in the compiled function, port and length two numbers it read
if not events:push({port = port, length = length}) then
	drops[0] = (drops[0] or 0) + 1
end
```

The kernel script opens it with the kernel's `map.queue`, which takes the path and the value's spec,
`map.queue("/sys/fs/bpf/lunatik/<script>/events", event)`, and `events:pop()` answers
`{port = ..., length = ...}`, or nil once the queue is empty.

* `push` takes one value, as the kernel's `push` takes it: a number for a `string.pack` format,
  `seen:push(port)`, and a table of the codec's fields by name for a `struct` codec, so the same line
  pushes a record in a kernel script. It queues the bytes the spec's `pack` writes, zero over the
  layout's bitfields.
* The table is built as [a struct key](#maps) is, in the call or in a local given its fields before it.
  A record that lacks a field is refused, "the map value lacks field 'length'", as the kernel's `push`
  raises on it, and so is one that names a field the codec has not or a bitfield, "a map value has no
  field 'len'", which the kernel's `push` leaves out.
* `push` answers `true` for a record it queued and `false` for one it did not, and the program goes
  on: a full queue keeps the records it holds. From Linux 6.15 `false` is also the answer where the
  kernel gives up on the queue's lock, whose wait it bounds.
* A value its field cannot pack stops the program, as one a map's spec cannot pack does.
* A field whose offset is not a multiple of its width is refused: "a push stores a field whole, and 2
  is not a multiple of its 4 bytes".
* A compiled function has no other use of a queue: `q[k]`, `q[k] = v`, `q:pop()` and `q:peek()` are
  refused.

A push calls a helper the kernel gives a program under any license, and needs no module's BTF. A value
the program computes for a field narrower than eight bytes may stop it, and a program that may stop
loads only under a GPL-compatible license ([The license](#the-license)). The helper's number is
`map_push_elem` of Lunatik's `linux.bpf`: over the kernel scripts of a Lunatik without it, a file that
pushes is refused, "carries no 'func.map_push_elem'" ([Messages](#messages)).

## The time

A compiled function reads the time as a kernel script does, `linux.time(clock.MONOTONIC)`, in
nanoseconds. A map's entry has no timeout, so one that is to hold for a while keeps the time it was
written at. This program drops the packets of a flow for two minutes after a verdict against it:

`quarantine.bpf.lua`:

```Lua
local map    = require("bpf.map")
local tc     = require("bpf.tc")
local linux  = require("linux")
local clock  = require("linux.clock")
local action = require("linux.tc").action

local BOUND <const> = 120 * 1000000000 -- two minutes, in nanoseconds

local denied = map.lru_hash("denied", {key = "I4", value = "I8", entries = 65536})

return tc.program(function(skb)
	local since = denied[skb:hash()]
	if since and linux.time(clock.MONOTONIC) - since < BOUND then
		return action.SHOT
	end
	return action.OK
end, {default = action.OK})
```

The kernel script that decides the verdict writes the entry, and nothing has to delete it. `hash` is the
flow's, and never 0, which `skb:hash()` gives for every packet that nothing hashed yet:

```Lua
local denied <close> = map.lru_hash("/sys/fs/bpf/lunatik/quarantine/denied", "I4", "I8")
denied[hash] = linux.time(clock.MONOTONIC)
```

* The clock counts from the host's boot and stands still while the host is suspended, so the two minutes
  are of a host that runs. No change of the host's date moves it.
* Every CPU reads one clock, and a kernel script the same one, so a time either keeps in a map compares
  with one a later run reads on any CPU. The program's read takes no lock, and of two close to each
  other the later one may give a slightly lower time (`ktime_get_mono_fast_ns`,
  `kernel/time/timekeeping.c`): an age may be below 0, which `<` takes as young.
* A call with no argument, which in a kernel script reads the host's date, one with another clock and
  one with a clock the program computes are refused, "linux.time reads linux.clock.MONOTONIC here, and
  no other clock". So is a call in the body, which runs on the host when the file is compiled:
  "linux.time is called in a compiled function, not in the body".
* `linux` holds `time` alone in a program file.

The read calls a helper the kernel gives a program under any license. Its number is `ktime_get_ns` of
Lunatik's `linux.bpf`: over the kernel scripts of a Lunatik without it, a file that reads the time is
refused, "carries no 'func.ktime_get_ns'" ([Messages](#messages)).

## Calls

A compiled function calls a Lua function the program file declares, or one a kernel script it
requires declares, installed as source. The callee is compiled once for each program that calls
it.

* It takes at most four arguments, each a number or the packet, and returns one value; Lua's nil
  fills every other result the caller asks for.
* Its first call fixes the types of its arguments: a later call with other types is refused,
  "'f' is called with a packet and compiled with a number".
* A callee that stops stops the program.
* A function written in C is refused, `print`, `pcall`, `ipairs` and `math.floor` among them:
  "'print' is not a Lua function this program file declares". So is recursion, "recursion through
  'walk'", and a call whose arguments include a call, `f(g(x))`, which is written
  `local y = g(x)` and then `f(y)`.
* `return f(x)` is a tail call, which is refused: write `local v = f(x)`, then `return v`.

## Calls into a kernel Lua runtime

A program hands a packet to Lua by calling a kernel Lua runtime, a kernel script run in softirq
context whose callback decides the packet. The body names the runtime with
`lunatik.runtime(script)`, of `lunatik`, the compile-time twin of the kernel's: `script` is the
script the runtime runs, its path below `/lib/modules/lua/` without `.lua`, as `lunatik run` takes
it, and nothing else ties the program to the runtime. The program calls the runtime's `run` method,
whichever its type. This program file hands Lua the UDP frames, and the kernel script drops one to
port 53 longer than 512 bytes:

`ports.bpf.lua`:

```Lua
local xdp     = require("bpf.xdp")
local lunatik = require("lunatik")
local struct  = require("struct")
local vmlinux = require("bpf.vmlinux")
local action  = require("linux.xdp").action
local eth     = require("linux.eth")
local ipproto = require("linux.socket").ipproto

local WORD <const> = 4 -- bytes in a unit of ihl

local ethhdr = struct(vmlinux.layout("ethhdr"))
local iphdr  = struct(vmlinux.layout("iphdr"))
local udphdr = struct(vmlinux.layout("udphdr"))

local limits = lunatik.runtime("limits")

return xdp.program(function(ctx)
	local p = ctx:packet()
	local ip = iphdr:view(p, eth.HLEN)
	if ethhdr:view(p, 0).h_proto ~= eth.proto.IP or ip.protocol ~= ipproto.UDP then
		return action.PASS
	end
	local port = udphdr:view(p, eth.HLEN + ip.ihl * WORD).dest
	local verdict = limits:run(port, #p)
	if verdict then
		return verdict
	end
	return action.PASS
end, {default = action.PASS})
```

`limits.lua`, the kernel script:

```Lua
local xdp    = require("xdp")
local action = require("linux.xdp").action

local WORD <const> = 8

local longest = {[53] = 512} -- the longest frame a port takes

local function callback(ctx)
	local argument = ctx:argument()
	local port, length = argument:getint64(0), argument:getint64(WORD)
	local limit = longest[port]
	if limit and length > limit then
		return action.DROP
	end
end

xdp.attach(callback)
```

```Shell
sudo install -m 0644 limits.lua /lib/modules/lua/limits.lua
sudo luaebpf -o /usr/local/lib/bpf/luaebpf/ports.bpf.o ports.bpf.lua
sudo lunatik run --context=softirq limits
sudo lunatik run --dev=eth0 ports
```

The first `lunatik run` starts the runtime and the second attaches the program, which calls
`limits` whatever its own name. The callback returns nothing for any other frame, so the call
answers nil there, and the program passes the frame.

* `limits:run(a, b)`, in the program's own function, runs the callback with the context of the
  packet the program runs on, `ctx:packet()` in an XDP callback and `ctx:skb()` in a TC one, and
  with the arguments, each a number, as 64-bit integers in order: `ctx:argument()` holds 8 bytes
  for each, which `ctx:argument():getint64(0)`, `getint64(8)` and on read, and is empty for
  `limits:run()`. A call from an XDP program reaches the callback `xdp.attach` registered, and one
  from a TC program the callback of `tc.attach`.
* The call answers the callback's verdict, a value of `linux.xdp.action` or `linux.tc.action`, or
  nil where none comes back: no runtime of that name runs in softirq with a callback attached, or
  the callback raises, returns nil or nothing, or returns what is not one of the hook's actions,
  `UNSPEC` included in a TC one. A runtime of process context is never called, and the module logs
  "'limits' is a process-context runtime, not dispatched"; a value that is not an action is logged
  as "invalid action". The call never stops the program.
* The answer is used only after `if v then`, `if not v then`, `v == nil` or `v ~= nil` tests it,
  which gives the verdict on one branch and nil on the other, a nil the program may return as its
  default verdict. `v = v or action.PASS` is such a test, since Lua compiles it as one. Any other
  use is refused, "'limits' may be nil here; test it first", and an ordered comparison "attempt to
  compare a runtime answer with a number".
* A call in a function the program calls is refused, "'limits' can only be called from the
  program's own function", since only the program's own function holds the context, and so is one
  in a program whose parameter does not hold it, "a call into the runtime passes the context,
  which the program's parameter does not hold". An argument that is not a number is refused,
  "argument #1 is a boolean, and a call into the runtime passes numbers", and so is a
  `lunatik.runtime` with no script, at its line, "lunatik.runtime takes a script". A call of the
  runtime itself is refused, "a runtime is called through its method; write 'limits:run(...)'",
  and so is any other method, "a runtime has no method 'call'; write 'limits:run(...)'".
* The name and the arguments are written on the program's stack while the call runs, 512 bytes it
  shares with the function's own values; a call they do not fit is refused, "the function needs 528
  bytes of stack, over the 512 eBPF allows", one with a name of 480 bytes among them.
* Each call runs the kernel's Lua interpreter on the packet path, the cost of a Lua call on every
  packet that reaches it: a program decides what it can by itself, a map in front, and calls Lua
  for the rest. `luaebpf` prints on stdout a line for each call it compiled,
  `<file>:<line>: calls the runtime '<name>'`, in the order it met them, and nothing for a file
  with none; for the file above, `ports.bpf.lua:19: calls the runtime 'limits'`.
* The object loads where the module of its call, `luaxdp` or `luatc`, carries BTF, which a module
  built after `sudo make btf_install` does. Where it carries none, `lunatik run` prints libbpf's
  "extern (func ksym) 'bpf_luaxdp_run': not found in kernel or module BTFs", exits 1 and leaves
  nothing attached.

## Loops

A numeric `for` is the only loop compiled. It makes the passes Lua makes.

* With bounds and a step the compiler knows, `for i = 14, 17 do`, it compiles for every kernel.
  The verifier walks it pass by pass when `lunatik run` loads it, so a loop of many passes is
  refused there: `for i = 1, 100000 do` gives "BPF program is too large", and one that reads the
  packet on each pass "The sequence of 8193 jumps is too complex", at fewer passes.
* With a bound or a step the program computes, `for i = 1, n do`, it compiles for every kernel.
  The kernel's iterator counts its passes, 8,388,609 at most, and a loop that would make more
  stops the program before its first pass. The iterator is a kfunc, which the kernel lets a
  program call only under its JIT: with `net.core.bpf_jit_enable` at 0 the load is refused, "JIT
  is required for calling kernel function", and on an architecture whose JIT calls none, "JIT does
  not support calling kernel function". From Linux 6.9 each pass also goes through the kernel's
  `may_goto`, which gives the loops of one call of a function a budget they share, each call
  starting it in full: about a quarter of a second where the kernel's JIT times the loops, x86
  from 6.15 and arm64 from 6.18 among them, and 8,388,608 passes after the first elsewhere, which
  one loop alone never spends. The program stops once it runs out, where Lua would make every
  pass. From 6.17 a kernel that times them writes "ERROR: Timeout detected for may_goto
  instruction" to the program's stderr stream when it stops one. Before 6.9 nothing bounds the
  time, so loops nested in one another make every pass they count.
* The verifier walks such a loop until a pass ends as an earlier one did, and a value the body
  carries from pass to pass, read by a later test the verifier decides, never ends one so. A count
  of the bytes that match, `n = n + 1` in the body and `if n > 3 then` after the loop, is such a
  value, since the verifier knows `n` on every pass, and so is a sum of the packet's bytes returned
  as `s & 3`, whose verdict test it decides from the two bits: each is refused at load, "The
  sequence of 8193 jumps is too complex" or "BPF program is too large". The same sum tested with
  `if s > 100 then` loads, and so does a flag the body sets, `found = true`, tested after the loop.
* A step of 0 is refused when the compiler knows it, "'for' step is zero", and stops the program
  when the program computes it.

`while`, `repeat`, a `goto` backwards and a generic `for` are refused.

## The license

The object declares one license for its programs, which the kernel reads when `lunatik run` loads
them. A program file names it in the options its constructors take, `license`, a string, and a
file that names none declares `Dual MIT/GPL`:

```Lua
return xdp.program(filter, {default = action.DROP, license = "GPL"})
```

* Every program of a file carries the license the object declares, since libbpf loads each under
  the object's one `license` section. A constructor whose license is not the one of the programs
  before it is refused at the line of its function, a program that names none counting as
  `Dual MIT/GPL`: "tc.program's license 'GPL' is not 'Dual MIT/GPL', the license of the programs
  before it". So is a license that is not a string, "xdp.program's license is not a string". Any
  string compiles, and libbpf keeps its first 63 bytes.
* The kernel reads the string for one thing, whether the program is GPL-compatible, which it is
  under `GPL`, `GPL v2`, `GPL and additional rights`, `Dual BSD/GPL`, `Dual MIT/GPL` and
  `Dual MPL/GPL` (`license_is_gpl_compatible`, `include/linux/license.h`) and under no other
  string. It keeps that alone: `bpftool prog show` prints `gpl` for a GPL-compatible program, and
  the string is read from the object, `readelf -p license protocols.bpf.o`.
* A program that calls a kernel function loads only under a GPL-compatible license, and a call
  into a runtime is such a call. Under any other, `lunatik run` prints the verifier's "cannot call
  kernel function from non-GPL compatible program", exits 1 and leaves nothing attached.
* A program that may stop logs through `bpf_trace_printk`, which the kernel gives only a
  GPL-compatible program, and only to a loader that holds `CAP_PERFMON`, as root does. Under any
  other license `lunatik run` prints "cannot call GPL-restricted function from non-GPL compatible
  program", exits 1 and leaves nothing attached; a read of the packet, a division, a map write and
  a verdict the program computes each may stop it. A program that stops nowhere, which reads its
  context, looks up its maps and returns verdicts the compiler knows, loads under any license.

## Where a compiled function and Lua differ

Lua decides some things only when the line runs, from the type a value has then. A compiled
function cannot, and is refused where its answer could differ from Lua's. A variable that holds a
number on one path and nil or a boolean on another is refused where `==` compares it or `if` tests
it, since the kernel holds `nil`, `false` and `0` as the same word:

```Lua
local v
if p:getbyte(14) > 0 then v = 7 end
if v == 7 then return action.DROP end -- "a number that may be nil cannot be compared with a number here"
```

Give the variable one type on every path: `local v = 0`. These are refused too:

* The value of a map lookup used before `if v then`: "'flows' may be nil here; test it first".
  The kernel lets the program read the value only past that test.
* A variable that holds a lookup in one map on one path and in another map on the other: "a map
  value here comes from more than one map". Which map it came from decides how its value is read.
* A variable that holds the answer of a call into a runtime on one path and another value on the
  other, tested where the two paths meet: "a runtime answer joined another value here, whose nil is
  0 and not -1; test it before the paths join". The kernel holds the answer's nil as -1 and every
  other nil as 0, and the word does not say which path it came from. Tested on the path of the
  call, the answer is a verdict or the nil every other path holds, and the paths join as any two do.
  What `skb:vlan()` answers is held and refused alike, as "a context answer".
* A variable that holds a view of one struct on one path and of another struct on the other: "a
  view here is of more than one struct". Which struct it views decides where a field is read.
* A view read in a function that has assigned the parameter its context or its packet came in: "a
  view is read through the context or a packet, which no parameter of the function holds here". A
  view keeps the offset it starts at and no packet, and its fields are read through that parameter.
* A method of the packet, the context or a codec called on a variable that a loop sets to nil, or
  to another value, after a pass that called it on its receiver: "'<method>' takes the <receiver>,
  not a <type>", e.g. "'getbyte' takes the packet, not a packet that may be nil" for `p:getbyte(i)`
  in a loop that sets `p = nil`. Lua raises on the pass where the variable is not the receiver, and
  the method would read through whatever word the register holds there.
* A method read into a variable and called through it, `m = p[k]` with `k` holding its name and then
  `m(p, 0)`: "'<method>' is called through a variable, not where it was read", e.g. "'getbyte' is
  called through a variable, not where it was read". Lua calls whatever the variable holds, which
  where two paths join may be either of two methods, and the compiler lowers a method for the call
  it is read for. One called on another value is refused as above, and a runtime, a codec or a queue
  is given there by its name: "'run' takes the runtime 'limits', not a runtime".
* A field read by a name a variable holds, `v = ip[k]`, or by any name past the function's 256th
  constant, into the variable just below the one the receiver was copied into before it:
  `local v, w`, then `w = ip; v = ip[k]`. Lua writes that pair as it writes `ip:protocol(...)`, a
  `MOVE` and a `GETTABLE`, and the compiler reads it as the method, which only its call takes: "a
  method cannot be compared with a number here", and refused as a method wherever else it is read.
  Lua reads the field, or nil where the receiver has none. Copy the receiver after the read.
* A verdict that may be nil: "the verdict may be nil here; test it first". The kernel would read
  nil as 0, which is an action.
* A verdict that may be a boolean: "the verdict may be a boolean here; return an action". The
  kernel's Lua answers a boolean with the hook's fallback, and the kernel holds `true` and `false`
  as the words of 1 and 0, which are actions, so a test of the word cannot tell them apart.
* Arithmetic on nil or a boolean, and an ordered comparison of a value that is not a number:
  "attempt to perform arithmetic on a nil value", "attempt to compare a context with a number".

One call is compiled to another answer: `skb:vlan(nil)` reads the ID in a kernel script, and takes the
tag out in a compiled function, as [The packet](#the-packet) says.

## Messages

Each refusal reads `luaebpf: <file>:<line>: <message>`.

| Message | You wrote | Write instead |
|---------|-----------|---------------|
| a tail call cannot be compiled | `return f(x)`, `return p:getuint16(12)` | `local v = f(x)`, then `return v` |
| a call with a variable number of values cannot be compiled | `f(g(x))`, `f(p:getbyte(1))` | `local b = g(x)`, then `f(b)` |
| 'ports' is indexed by a value the compiler cannot resolve | `ports[i]`, `i` read from the packet or a loop | a map, or one comparison per value |
| '#' cannot be applied in a compiled function | `#ports`, a table of the body | `local N <const> = #ports` in the body |
| a table constructor cannot run in the kernel; build it in the file body | `{1, 2}` in the function | the table in the body |
| a map key spec packs one value or is a struct codec | `map.hash("flows", {key = "I4I4", ...})` | a `struct` codec |
| an array map is keyed by an integer, not a struct codec | `map.array("hits", {key = tuple, ...})` | `map.hash` |
| a longest-prefix-match map is keyed by a struct codec of 5 to 260 bytes | `map.lpm_trie("networks", {key = "I8", ...})`, or a codec of the length alone | a `struct` codec, the length then the address |
| a map key has no field 'sprot' | `flows[{sprot = sport, ...}]` | the names of the codec's layout |
| the map key lacks field 'dport' | `flows[flow]`, `flow.dport` given on one path only | the field on every path |
| the map key field 'proto' 300 does not fit 'I1' | `{proto = 300, ...}` | a value the field's width and sign hold |
| a map key or value is given its fields by name | `flow[1] = saddr`, `flow[name] = saddr` | `flow.saddr = saddr` |
| the map 'flows' is keyed by a struct; its key is a table of its fields | `flows[1]` | `flows[{saddr = saddr, ...}]` |
| a map key or value cannot be copied in a compiled function | `local copy = flow`, then `flows[copy]` or `events:push(copy)`; `flow = {...}`, `flow` a local declared above | `flows[flow]`; `local flow = {...}` |
| 'a map key or value' is read from a value the compiler cannot resolve | `flow.saddr`, `flow[1]`, `flow` a map key or a queue's record | the value the field was given |
| a map key or value field is a number here | `{saddr = true, ...}` | a number |
| a queue map has no key | `map.queue("events", {key = "I4", ...})` | `{value = ..., entries = ...}` |
| 'events' is a queue, which a compiled function only pushes to | `events[1]`, `events[1] = 1`, `events.x` | `events:push(...)` |
| a queue has no method 'pop' in a compiled function, which only pushes to it | `events:pop()`, `events:peek()` | the kernel's `bpf.map` in a kernel script |
| a push to 'events' takes one value, not 2 | `events:push(port, length)`, `events:push()` | `events:push({port = port, length = length})` |
| the queue 'events' holds a struct; its value is a table of its fields | `events:push(port)`, or a table of the body | a table the function builds, `events:push({port = port, ...})` |
| the map value lacks field 'length' | `events:push({port = port})`, `length` given on one path only | the field on every path |
| a map value has no field 'len' | `events:push({len = length, ...})`, `v.len`, `v` a struct value | the names of the codec's layout; a push takes no bitfield |
| a push stores a field whole, and 2 is not a multiple of its 4 bytes | a push to a queue whose codec has a four-byte field at offset 2 | the field at a multiple of its width |
| the map value field 'port' 65536 does not fit 'I2' | `events:push({port = 65536, ...})` | a value the field's width and sign hold |
| '..' cannot be applied in a compiled function | `a .. b` | the string in the body |
| 'print' is not a Lua function this program file declares | `print`, `pcall`, `math.floor`, `ipairs` in a generic `for` | a Lua function of the file |
| global 'limit' is not a compile-time value | a global the body never set | set it in the body |
| a global cannot be assigned in a compiled function | `counter = 1` | a map |
| a table cannot be written in a compiled function | `t.x = 1`, `t[1] = 1`, `t` a table of the body | a map |
| an upvalue cannot be assigned in a compiled function | `n = n + 1`, `n` a local of the body | a map |
| a closure cannot be created in a compiled function | `function () ... end` in the function | a function of the body |
| a compiled function takes at most 4 arguments, not 5 | five arguments | four (#2094) |
| a compiled function returns at most one value | `return a, b` in a callee | one value |
| recursion through 'walk' | a function that calls itself | a `for` |
| the packet has no method 'getuint64' | `getuint64`, `setbyte` | the reads of [The packet](#the-packet) |
| the context has no method 'connmark' | `skb:connmark()`, `ctx:argument()` | the methods of [The packet](#the-packet) |
| 'vlan' takes nil alone: writing it is not compiled yet | `skb:vlan(10)`, `skb:vlan(nil, nil)` | `skb:vlan(nil)`, which takes the tag out |
| 'data_end' is a packet bound, not a number; '#' on the packet is its length | `ctx.data_end - ctx.data` | `#p` |
| 'flows' may be nil here; test it first | a lookup, the answer of a call into a runtime, or `skb:vlan()`, used untested | `if v then` |
| attempt to compare a runtime answer with a number | `limits:run(1) < 5` | `if v then`, then `v < 5` |
| a runtime answer joined another value here, whose nil is 0 and not -1; test it before the paths join | `if v then`, `v` the answer on one path and nil on another | `if v then` on the path of the call |
| attempt to compare a context answer with a number | `skb:vlan() < 5` | `if v then`, then `v < 5` |
| a context answer joined another value here, whose nil is 0 and not -1; test it before the paths join | `if v then`, `v` what `skb:vlan()` answered on one path and nil on another | `if v then` on the path of `skb:vlan()` |
| 'limits' can only be called from the program's own function | a call into a runtime in a function the program calls | the call in the program's function |
| a call into the runtime passes the context, which the program's parameter does not hold | `xdp.program(function() ... end, opts)` calling `limits:run(1)` | `function(ctx)` |
| argument #1 is a boolean, and a call into the runtime passes numbers | `limits:run(true)`, `limits:run(p)` | a number |
| lunatik.runtime takes a script | `lunatik.runtime()` | `lunatik.runtime("limits")` |
| a runtime is called through its method; write 'limits:run(...)' | `limits(1)` | `limits:run(1)` |
| a runtime has no method 'call'; write 'limits:run(...)' | `limits:call(1)` | `limits:run(1)` |
| linux.time reads linux.clock.MONOTONIC here, and no other clock | `linux.time()`, `linux.time(clock.BOOTTIME)` | `linux.time(clock.MONOTONIC)` |
| linux.time is called in a compiled function, not in the body | `local start = linux.time(clock.MONOTONIC)` in the body | the call in the function |
| the function needs 528 bytes of stack, over the 512 eBPF allows | a call into a runtime named by 480 bytes | a shorter name |
| the function compiles to `<n>` instructions, and a jump in it spans more than the `<S16_MAX>` a jump reaches | a function of eleven hundred reads of the packet | part of it in a function it calls |
| `'<method>' takes the <receiver>, not a <type>`, e.g. 'getbyte' takes the packet, not a packet that may be nil, or 'run' takes the runtime 'limits', not a runtime | a method called on a variable a loop sets to another value, e.g. `p:getbyte(i)` in a loop that sets `p = nil`, or one read into a variable and called on another value, e.g. `local m, s, k` and `local r = limits`, then `k = "run"; s = r; m = r[k]` and `m(words, 1)` | a variable of its own for the other value; `words:run(1)` |
| `'<method>' is called through a variable, not where it was read`, e.g. 'getbyte' is called through a variable, not where it was read | a method read into a variable and called through it, e.g. `local m, s, k`, then `k = "getbyte"; s = p; m = p[k]` and `m(s, 0)` | the call where the method is read, `p:getbyte(0)` |
| a method cannot be compared with a number here | `local v, w`, then `w = ip; v = ip[k]` and `v == 6`, `k` a field's name | the copy after the read, `v = ip[k]; w = ip` |
| a number that may be nil cannot be compared with a number here | `==` on a variable nil on one path | `local v = 0` |
| a number that may be nil has no truth value in a compiled function | `if v then`, `v` nil on one path | `local v = 0`, then `if v ~= 0 then` |
| the verdict may be nil here; test it first | `return v`, `v` nil on one path | a verdict on every path |
| the verdict may be a boolean here; return an action | `return ip.protocol == ipproto.TCP` | `if ip.protocol == ipproto.TCP then return action.DROP end` |
| the verdict 11 is not an XDP action | `return 11`, a value no action of the program's type | an action of `linux.xdp.action` or `linux.tc.action` |
| xdp.program's default verdict is not an XDP action | `xdp.program(fn)`, `{default = 5}`, `{default = "drop"}` | `{default = action.DROP}`, and `tc.program` alike |
| xdp.program's error verdict is not an XDP action | `{error = 5}`, `{error = "pass"}`, `{error = true}` | `{error = action.PASS}`, or no `error`, and `tc.program` alike |
| 'luaebpf_errors' is the map a program's errors are counted in | `map.hash("luaebpf_errors", spec)` | another name |
| xdp.program's license is not a string | `{license = 2}` | `{license = "GPL"}` |
| tc.program's license 'GPL' is not 'Dual MIT/GPL', the license of the programs before it | `license = "GPL"` on one program of a file, and none on another | the same `license` on every program |
| 'half' is a float, which a compiled function cannot hold | `local half = math.sqrt(4)` in the body | an integer |
| malformed number near '.5', which `lunatic` prints before `lunatic could not compile it` | `2.5` | an integer: the kernel's Lua has no float |
| 'while', 'repeat' and a 'goto' backwards are not compiled yet | `while`, `repeat`, a `goto` backwards | a numeric `for` |
| 'for' step is zero | `for i = 1, 10, 0` | a step that is not 0 |
| the map key -1 does not fit 'I4' | a key or a value outside its spec | a value its spec packs |
| module 'byteorder' not found | `require` of a C module | a Lua module under `/lib/modules/lua/`, or the directory `--scripts` names |

The body requires a kernel script from `/lib/modules/lua/`, where Lunatik installs them, and one
missing there from the ones luaebpf installs, which a host with no Lunatik compiles with: `class`,
`struct` and every `linux.*` table of kernel constants, `linux.eth` and `linux.xdp` among them. The
directory `--scripts` names is read alone.

Kernel scripts older than the compiler, under `/lib/modules/lua/` or the directory `--scripts` names,
stop a compile at the first table or entry it reads that they do not carry, with no file and line of
the program file: `luaebpf: /lib/modules/lua/linux/bpf.lua carries no 'max': the kernel scripts under
/lib/modules/lua predate the compiler`. The directory takes the kernel scripts of the Lunatik the
compiler's release names, or of a later one, with the action tables of `linux/xdp.lua` and `linux/tc.lua`
whole. The verdicts of a program type run from the lowest action of its table to the highest: where the
table lacks one of the two, the compile refuses that verdict, or the program stops where it computes it.

## The command

```
luaebpf [--btf=<file>] [--scripts=<dir>] [--strip] [-o <object>] <program>
luaebpf --errors <root>
luaebpf run --dev=<ifname> <object> <root>
luaebpf stop <root>...
```

`luaebpf` runs on a host with no Lunatik. The first form compiles `<program>` into `<object>`, or, with
no `-o`, into the file's own name with `.o` in place of `.lua`, and needs no `sudo` where the user may
write the object. `--btf` and `--scripts` name what it reads of a kernel other than the running one, its
BTF and its kernel scripts. The second reports the errors of the program whose pins live in the
directory `<root>`, and needs `sudo`, since the pins are root's
([When a program cannot be compiled or computed](#when-a-program-cannot-be-compiled-or-computed)).
`run` and `stop` attach a program and take it down
([Running a program without Lunatik](#running-a-program-without-lunatik)). Each is a verb as the first
word alone: a program file of that name compiles as `luaebpf ./run`.

It exits 0 when done, 1 with `luaebpf: <message>` on stderr for a program file it refuses, an object it
cannot write, errors it cannot read, a run or a stop that fails or a directory with no program running,
and 2 with the message and the usage for a wrong command line.

An object holds the text of each Lua line it was compiled from, which the verifier's log quotes, and the
path of each source file. `--strip` writes one without them, to distribute without its source: it names
each file without its directory, so two files of one name are not told apart. It keeps the line numbers,
which Lua's own strip, `luac -s`, removes, so a stop still logs `protocols.bpf.lua:18: out of bounds`, and it
keeps the names of the functions, the programs, the maps and the runtimes. Before Linux 6.9 the
verifier's log names no line of a stripped object. From Lua, the option is a field of the fourth argument:

```Lua
local luaebpf = require("luaebpf")

local object = luaebpf.compile("protocols.bpf.lua", nil, nil, {strip = true})
```

## Running a program without Lunatik

`luaebpf run` attaches every program of an object to a device, and `luaebpf stop` takes them down:

```Shell
luaebpf -o runt.bpf.o runt.bpf.lua
sudo luaebpf run --dev=eth0 runt.bpf.o /sys/fs/bpf/runt
sudo luaebpf --errors /sys/fs/bpf/runt
sudo luaebpf stop /sys/fs/bpf/runt
```

The last word is the run's root, the directory its maps and its links are pinned in, on the BPF
filesystem at `/sys/fs/bpf`, which refuses a name with a dot. There is no default. `run` makes the
directory where it is missing, in one that exists, and `stop` removes it.

* The program runs until its stop, though the command has exited. Until then the run holds the device's
  XDP hook, or a place on its tcx chain after the programs already there, its maps and what they count,
  and the kernel module of a runtime the program calls.
* A root is one run's. A run over a directory that holds pins is refused, "/sys/fs/bpf/runt already
  holds pins", and what runs there goes on. A second device takes a second root, whose maps are its own.
  Two commands at once over one root are not told apart.
* A run that fails exits 1, with the verifier's log where the kernel refused the program, and leaves
  nothing attached and nothing pinned.
* `stop` has the program off the device when it returns. It takes several roots, and goes on past one it
  cannot stop. It opens every file of the directory first, and removes nothing where one is no pin. It
  also takes down the pins a run left that was killed halfway.
* A root belongs to the command that made it. Lunatik keeps its own, `/sys/fs/bpf/lunatik/<script>`,
  which `lunatik stop` takes down with the script, and `lunatik unload` takes down no run of
  `luaebpf run`.

A program that [calls a runtime](#calls-into-a-kernel-lua-runtime) is run by `lunatik run --dev`, on a
host with Lunatik, whose runtime it calls. `luaebpf run` starts no runtime, and what it attaches keeps
`luaxdp` or `luatc` loaded, past a `lunatik unload`, until `luaebpf stop`.

From Lua, `luaebpf.run(object, root, device)` and `luaebpf.stop(root)` do the same, and answer `true`,
or `nil` and the message:

```Lua
local luaebpf = require("luaebpf")

assert(luaebpf.run("runt.bpf.o", "/sys/fs/bpf/runt", "eth0"))
assert(luaebpf.stop("/sys/fs/bpf/runt"))
```

## Schedulers

A program file may declare a **scheduler** instead of a device program. A scheduler is a
`struct sched_ext_ops`, the kernel's `sched_ext` (`CONFIG_SCHED_CLASS_EXT`, Linux 6.12 and later)
registers as a unit: the functions it carries are its callbacks, each compiled to eBPF and run by
the kernel at a scheduling event, and its scalar fields configure it. `bpf.scx.scheduler` declares
one, and the object `lunatik bpf` writes carries a `.struct_ops.link` section rather than a program
per device hook, which needs libbpf 1.2.0 or later on the machine that loads it: below it `lunatik run`
refuses with `sched_ext needs libbpf 1.2.0`.

The minimal scheduler is a `name` and an `init` callback that takes no argument and returns `0` to
let it load:

```Lua
local scx = require("bpf.scx")

return scx.scheduler{
	name = "minimal",
	init = function() return 0 end,
}
```

```Shell
sudo lunatik bpf -o /usr/local/lib/bpf/luaebpf/minimal.bpf.o minimal.bpf.lua
sudo lunatik run minimal
```

A scheduler takes **no device**: the kernel attaches it to no interface, it registers its
`struct_ops` with `sched_ext` as a whole, and from then on it schedules every task. So `lunatik run`
takes no `--dev`, and one given a scheduler is refused, `minimal is a scheduler and takes no device`,
as a device program given no `--dev` is refused the missing one. The run registers the scheduler and
pins the link that holds it at `/sys/fs/bpf/lunatik/minimal/<name>-link`, the way it pins a device
program's link, so the scheduler stays registered once the command has exited; `lunatik stop minimal`
unregisters it and the kernel's default scheduler takes over again.

`init` returns an `s32`, and one that returns no value returns `0`. A boolean is refused, `the verdict
may be a boolean here; return an action`, and so is a value the compiler holds that no `s32` does, `the
verdict 4294967296 is not an s32`. It [stops](#when-a-program-cannot-be-compiled-or-computed) where a
device program does, and where it computes such a value, and returns `-1` there. `sched_ext` then disables the scheduler as it enables it and logs
`ops.init() failed (-1)`, and the run reports no failure, since `sched_ext` reports a failed `init`
in the kernel's log rather than to the registration. A program file declares one scheduler, since
`sched_ext` enables one at a time, and no device program beside it, which `lunatik run` would not
attach.

A scheduler names a kernel Lua script beside it as a device program does, `minimal.lua`, whose
runtime `lunatik run` starts before it registers the scheduler. No callback
[calls into it](#calls-into-a-kernel-lua-runtime) yet: the call passes the context, which a
scheduler's callback does not take, and is refused, `a call into the runtime passes the context,
which the program's parameter does not hold`. The minimal scheduler names none, so no runtime starts
and `lunatik list` does not name it.

`lunatik bpf` reads the kernel's `sched_ext_ops` from its BTF, so it compiles a scheduler only where
that BTF carries the struct, a kernel built with `CONFIG_SCHED_CLASS_EXT`: elsewhere the file is
refused, `the kernel BTF has no struct 'sched_ext_ops'`. The members the object sets, `init` and
`name` here, libbpf matches to the kernel's struct by name, at the kernel's own byte offsets and
whole size, so the object carries only those and loads on any kernel of that layout.

### Callbacks that take arguments

Past `init`, a scheduler may carry `select_cpu`, `enqueue` and `dispatch`, the callbacks `sched_ext`
runs as it picks a CPU for a waking task and as it queues and dispatches a runnable one. Each takes
the arguments `sched_ext` hands it, and `lunatik bpf` types them from the member's prototype in the
kernel's BTF rather than from a count the compiler carries: a scalar is a number, and a `struct
task_struct *` a **kernel pointer**. A callback given more arguments than its member's prototype has
is refused, `the scheduler's enqueue takes at most 2 arguments`.

A kernel pointer is not a value the eBPF program may read: it names a kernel object the verifier
trusts a callback to hand to a kfunc and to nothing else. So the compiler refuses every use of it but
that: a field read, an index, a store, arithmetic, a comparison, a return and a map key are each
refused, `a kernel pointer may only be passed to a kfunc`, or, where the pointer would need a value
the kernel holds in a register, `a kernel pointer has no value in the kernel here`.

The one kfunc this slice forwards a task to is `scx.dsq_insert`, which hands a task to a dispatch
queue, `scx_bpf_dsq_insert` in the kernel (Linux 6.13 and later, where it carries that name).
`scx.DSQ_GLOBAL` is the built-in global queue the kernel dispatches from with no `dispatch` callback
of the scheduler's, and `scx.SLICE_DFL` the slice it refills a task with. A minimal runnable
scheduler lets a wakeup reach `enqueue` and inserts the task there:

```Lua
local scx = require("bpf.scx")

return scx.scheduler{
	name = "simple",
	init = function() return 0 end,
	-- dispatches nothing, so a wakeup reaches enqueue even where an idle CPU would take the task
	select_cpu = function(p, prev_cpu, wake_flags) return prev_cpu end,
	enqueue = function(p, enq_flags) scx.dsq_insert(p, scx.DSQ_GLOBAL, scx.SLICE_DFL, enq_flags) end,
}
```

`scx.dsq_insert` takes the task first and three numbers after it: a number where it takes the task,
or a task where it takes a number, is refused, `'scx_bpf_dsq_insert' takes a kernel pointer as
argument #1`. The object names the kfunc as an undefined symbol its `.ksyms` carries, which libbpf
resolves against the running kernel's BTF as it loads, as it resolves the runtime's kfunc for a
device program that [calls into a runtime](#calls-into-a-kernel-lua-runtime).

## How a program file becomes a program

```
  luaebpf -o filter.bpf.o filter.bpf.lua                   on the host

  filter.bpf.lua
  +----------------------------------------------------+
  | the body       runs once, now, on the host         |
  |   map.array(counts, {...})       --> a map         |
  |   xdp.program(fn, {...})         --> a program     |
  | the function   compiled now, run later, per packet |
  +----------------------------------------------------+
         |
         | 1. lunatic, the Lua compiler of the kernel, compiles the file:
         |    the bytecode the kernel would run, integers only
         v
  the chunk of the program file
         |
         | 2. the Lua of the CLI (lua5.5) runs the body from that chunk;
         |    require finds bpf.xdp, bpf.tc, bpf.map, lunatik and linux,
         |    then the kernel scripts under /lib/modules/lua/ and the ones
         |    luaebpf installs, or the --scripts directory alone
         v
  the programs and the maps the body declared
         |
         | 3. the translator turns each program function, and each Lua
         |    function it calls, into eBPF instructions; outside the
         |    subset, luaebpf: file:line: reason, exit 1, no object
         v
  eBPF instructions, each one tagged with its Lua line
         |
         | 4. the object is written for the kernel lunatik.config names,
         |    with the offsets of the context fields read from its BTF
         v
  filter.bpf.o          installed as /usr/local/lib/bpf/luaebpf/filter.bpf.o
```

A program file, `<name>.bpf.lua`, may declare several programs. Each is named by the `name` its
constructor takes, or after the file, and a run attaches every one of them, the TC
programs of a hook one after the other on its tcx chain in the order the file declares them, as
[Compiled programs](https://luainkernel.github.io/lunatik/topics/02-running-scripts.md.html#compiled-programs) describes.

`luaebpf` compiles for the kernel `lunatik.config` names, the one whose tree `make` was handed, the
running kernel's by default, and not the one a compile runs on: a host that changes its kernel builds
and installs again. It is an installed Lunatik's, or luaebpf's copy where there is none. Three facts of
that kernel change what compiles:

* Linux 6.9 or later compiles a `for` whose bounds the program computes; an earlier kernel
  refuses it.
* A kernel without efficient unaligned access refuses a read wider than a byte, from the packet or
  from a map value (#2047).
* The object takes the kernel's byte order.

The offsets of the context fields come from the kernel's BTF, `/sys/kernel/btf/vmlinux` unless
`--btf` names another file, so a program that reads its context, or the packet, compiles only
where that BTF is. Compiling for another kernel is in
[Program files](https://luainkernel.github.io/lunatik/topics/02-running-scripts.md.html#program-files). A TC program needs libbpf 1.3.0 or later on
the machine that loads it.

