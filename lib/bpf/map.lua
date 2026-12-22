--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Declares a map in a program file.
--
-- The compile-time twin of the kernel `bpf.map`: constructors of the same names and the same spec
-- vocabulary, producing a BTF-defined map in the object instead of opening a pinned one.
-- @module bpf.map
-- @usage
-- local map = require("bpf.map")
--
-- local flows = map.hash("flows", {key = "I4", value = "I4", entries = 65536})
-- local hits  = map.array("hits", {key = "I4", value = "I8", entries = 1})
-- local seen  = map.queue("seen", {value = "I4", entries = 1024})

local insn     = require("luaebpf.insn")
local maps     = require("luaebpf.maps")
local emit     = require("luaebpf.emit")
local proto    = require("luaebpf.proto")
local bpf      = proto.script("linux.bpf")
local map_type = bpf.map_type

local MAXENTRIES <const> = 0xffffffff -- max_entries is a __u32
local INDEX      <const> = 4          -- array_map_alloc_check refuses any other key_size
local PREFIXLEN  <const> = 4          -- the __u32 a longest-prefix-match key opens with
local SHORTEST   <const> = PREFIXLEN + 1   -- trie_alloc takes 1 to 256 bytes of address past it,
local LONGEST    <const> = PREFIXLEN + 256 -- bounds that no kernel header carries
local CALLER     <const> = 2          -- each constructor tail-calls declare, so this is its caller
local CHECK      <const> = CALLER + 1 -- a check declare calls is one frame below it
local SPEC       <const> = CHECK + 1  -- and codecof, which no reader tail-calls, one below its reader

-- BTF names a map's attributes through a struct of that name, and btf_name_valid_identifier
-- refuses anything else, so the object either fails to load or loses the BTF its lines live in
local IDENTIFIER <const> = "^[%a_][%w_]*$"

local map = {}

local function measure(spec)
	local size = string.packsize(spec)
	return size, select("#", string.unpack(spec, ("\0"):rep(size))), string.unpack(spec, ("\xff"):rep(size))
end

-- a spec the kernel reads as one fixed-size integer: the format itself says how wide it is, and
-- all ones comes back negative exactly when it is signed. Protected, since a format Lua can
-- size but not read back raises rather than answering.
local function scalar(spec)
	if type(spec) ~= "string" then
		return nil
	end
	local read, size, values, value = pcall(measure, spec)
	if not read or values ~= 2 or math.type(value) ~= "integer" then
		return nil
	end
	-- padding packs as zeros, so all ones packs back whole only where the integer fills the spec
	if string.pack(spec, value) ~= ("\xff"):rep(size) then
		return nil
	end
	local signed = value < 0
	-- an eBPF load and store take the kernel's byte order, and nothing here swaps; "=" or none names it there
	local order = emit.bigendian and ">" or "<"
	local native = string.pack(order .. spec:gsub("=", order), 1)
		== string.pack(order .. (signed and "i" or "I") .. size, 1)
	return {format = spec, size = size, signed = signed, native = native}
end

-- the width in a spec that no eBPF load covers, or nil where every one of them is covered
local function unreadable(spec)
	for _, field in pairs(spec.fields or {spec}) do
		if not insn.loadable(field.size) then
			return field.size
		end
	end
end

-- a struct codec, whose layout says where every field sits and how wide it is, and its fields in the
-- order codec:pack takes them; a value reads its bitfields too, which a key packs as padding, as
-- codec:pack does
local function record(spec, bitfields)
	if type(spec) ~= "table" or spec.pack == nil or spec.layout == nil then
		return nil
	end
	local fields = {}
	for _, field in ipairs(spec.layout.fields) do
		fields[field.name] = field
	end
	for _, field in ipairs(bitfields and spec.layout.bitfields or {}) do
		fields[field.name] = field
	end
	return {size = spec.size, fields = fields, order = spec.fields, native = true}
end

local function named(kind, name, spec)
	if type(name) ~= "string" or type(spec) ~= "table" or math.type(spec.entries) ~= "integer" then
		error(("map.%s takes a name and a spec"):format(kind), CHECK)
	end
	if not name:match(IDENTIFIER) then
		error(("a map name is a C identifier, not '%s'"):format(name), CHECK)
	end
	if name == emit.ERRORS then
		error(("'%s' is the map a program's errors are counted in"):format(name), CHECK)
	end
end

-- the codec of a map's key or value, `what` it is in a refusal
local function codecof(format, what, bitfields)
	local codec = scalar(format) or record(format, bitfields)
	if codec == nil then
		error(("a map %s spec packs one value or is a struct codec"):format(what), SPEC)
	end
	if not codec.native then
		error(("a map is read in the kernel's byte order, not '%s'"):format(format), SPEC)
	end
	local width = unreadable(codec)
	if width ~= nil then
		error(("a map reads 1, 2, 4 or 8 bytes at a time, not %d"):format(width), SPEC)
	end
	return codec
end

local function valueof(spec)
	return (codecof(spec.value, "value", true))
end

local function anykey(spec)
	return (codecof(spec.key, "key", false))
end

-- array_map_alloc_check creates an array keyed by INDEX bytes alone
local function indexkey(spec)
	local key = codecof(spec.key, "key", false)
	if key.fields ~= nil then
		error("an array map is keyed by an integer, not a struct codec", CHECK)
	end
	if key.size ~= INDEX then
		error(("an array map is keyed by %d bytes, not %d"):format(INDEX, key.size), CHECK)
	end
	return key
end

-- trie_alloc takes a key of SHORTEST to LONGEST bytes, and an integer is no prefix: the kernel's byte
-- order would decide which half of it is the length
local function prefixkey(spec)
	local key = codecof(spec.key, "key", false)
	if key.fields == nil or key.size < SHORTEST or key.size > LONGEST then
		error(("a longest-prefix-match map is keyed by a struct codec of %d to %d bytes"):format(SHORTEST, LONGEST), CHECK)
	end
	return key
end

-- queue_stack_map_alloc_check refuses any key_size but 0
local function nokey(spec)
	if spec.key ~= nil then
		error("a queue map has no key", CHECK)
	end
end

-- the maps a program file may declare, under the name of the constructor that declares them: the type,
-- what reads the key from the spec, and the flag trie_alloc asks for
local kinds = {
	hash         = {type = map_type.HASH, keyof = anykey},
	array        = {type = map_type.ARRAY, keyof = indexkey},
	lru_hash     = {type = map_type.LRU_HASH, keyof = anykey},
	percpu_hash  = {type = map_type.PERCPU_HASH, keyof = anykey},
	percpu_array = {type = map_type.PERCPU_ARRAY, keyof = indexkey},
	lpm_trie     = {type = map_type.LPM_TRIE, keyof = prefixkey, flags = bpf.flag.NO_PREALLOC},
	queue        = {type = map_type.QUEUE, keyof = nokey},
}

local function sized(entries)
	if entries < 1 or entries > MAXENTRIES then
		error(("a map holds between 1 and %d entries, not %d"):format(MAXENTRIES, entries), CHECK)
	end
end

local function declare(kind, name, spec)
	local row = kinds[kind]
	named(kind, name, spec)
	local key, value = row.keyof(spec), valueof(spec)
	sized(spec.entries)
	local declared = maps.declare{name = name, type = row.type, flags = row.flags,
		entries = spec.entries, key = key, value = value}
	if declared == nil then
		error(("'%s' is declared twice"):format(name), CALLER)
	end
	return declared
end

for kind in pairs(kinds) do
	map[kind] = function(name, spec)
		return declare(kind, name, spec)
	end
end

---
-- Declaring a map in a program file.
--
-- These constructors run in the body of a program file, under `luaebpf`, and declare a map
-- the object carries. A map needs a name whether or not a compiled function references it:
-- `lunatik run` creates the map and pins it at `/sys/fs/bpf/lunatik/<script>/<name>`, where a
-- kernel script opens it with the kernel's constructor of the same name, which takes the path and
-- the two specs, `map.hash(path, keyspec, valuespec)`, or a queue's one, `map.queue(path, valuespec)`.
-- The name `luaebpf_errors` is the compiler's, the map it counts a program's errors in.
--
-- In a compiled function a map reads as a table: `m[k]` gives the value or nil, `m[k] = v`
-- inserts or replaces, `m[k] = nil` deletes. A hash, an LRU hash or a per-CPU hash keyed by a
-- `struct` codec is keyed by a table the function builds, its fields given by name,
-- `m[{saddr = saddr, dport = dport}]`, as the kernel module keys it, whose bytes are those
-- `codec:pack` writes. A lookup's value is used only after `if v then` tests
-- it, which is what the verifier requires of the pointer underneath; any other use is refused,
-- "'<name>' may be nil here; test it first". A lookup in an array within its entries always finds
-- a value, 0 where nothing was written. A key or a value its spec cannot pack, and an update or a
-- delete the map refuses, a full hash map or `lpm_trie`, a prefix longer than its address, an index past
-- an array, a delete from an array, stop the program, which returns its error verdict, `XDP_ABORTED` or
-- `TC_ACT_SHOT` where it names none.
-- A `struct` value spec gives a read-only
-- value read by field name, `v.ttl`, as the kernel module decodes such a value into a table keyed by
-- the layout's names, and a bitfield, `v.ihl`, as the codec's view reads it; an index into it is
-- refused, and so is a field wider than a byte on a kernel without efficient unaligned access, as a
-- packet read is.
--
-- An `lpm_trie` is keyed by a prefix, a `struct` codec whose first four bytes hold its length in bits, in
-- the kernel's byte order, and the rest the address, most significant byte first. `m[k]` gives the value
-- of the longest prefix the map holds that contains the key's address, within the key's own length, so a
-- program looks up a whole address, `m[{len = 32, addr = addr}]` for IPv4 and 128 bits for IPv6;
-- `m[k] = v` and `m[k] = nil` write and delete the prefix `k` itself.
--
-- A per-CPU map, `percpu_hash` or `percpu_array`, holds a value for each CPU under one key. In a
-- compiled function `m[k]` gives the running CPU's own value and `m[k] = v` writes it alone; a key a
-- `percpu_hash` does not hold is inserted with `v` on that CPU and 0 on every other. `m[k] = nil`
-- deletes the key from every CPU of a `percpu_hash`, and stops the program on a `percpu_array`, as on
-- an array. A program counts with no add lost, `m[k] = (m[k] or 0) + 1`, since XDP and TC run with
-- bottom halves off and no other run of the program reaches that CPU's value between the lookup and
-- the update; on a `PREEMPT_RT` kernel from v6.18 without `PREEMPT_RT_NEEDS_BH_LOCK`, its default,
-- two runs on one CPU may interleave there and lose an add. Whoever reads the count sums each CPU's
-- value, as `bpftool map lookup` prints them; the kernel's `bpf.map` has no constructor of either
-- name.
--
-- A queue has no key, and a compiled function only appends to it: `q:push(value)` takes one value, as the
-- kernel module's does, a number, or for a `struct` codec a table the function builds, its fields given
-- by name, `q:push({port = port, length = length})`, and queues the bytes the spec's `pack` writes. It
-- answers `true` for a record it queued and `false` for one it did not, as when the queue is full, and
-- the program goes on either way; a value its spec cannot pack stops it.
-- @section declare

---
-- Declares a hash map in a program file, which `luaebpf` compiles.
-- @function bpf.map.hash
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{key, value, entries}`; `key` and `value` are each a `string.pack` format of
--   one fixed-size integer or a `struct` codec, and `entries` is the map's capacity
-- @treturn table the declared map, a table proxy inside a compiled function
-- @raise `map.hash takes a name and a spec`, `a map name is a C identifier, not '<name>'`, `a
--   map key spec packs one value or is a struct codec`, `a map value spec packs one value or is a
--   struct codec`, `a map is read in the kernel's byte order, not '<spec>'`, `a map reads 1, 2, 4
--   or 8 bytes at a time, not <n>`, `a map holds between 1 and 4294967295 entries, not <n>`,
--   `'<name>' is declared twice`, or `'luaebpf_errors' is the map a program's errors are counted in`;
--   and where a compiled function keys a map keyed by a `struct` codec, `a map key has no field
--   '<name>'`, `the map key lacks field '<name>'`, `a map key or value is given its fields by name`, `a
--   map key or value field is a number here`, `the map key field '<name>' <n> does not fit '<item>'`,
--   `the map '<name>' is keyed by a struct; its key is a table of its fields`, `a map key or value
--   cannot be copied in a compiled function`, or `'a map key or value' is read from a value the
--   compiler cannot resolve`

---
-- Declares an array map in a program file, whose keys are its `u32` indices.
-- @function bpf.map.array
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{key, value, entries}`, as `hash` takes, the key a format four bytes wide
-- @treturn table the declared map
-- @raise as `hash` raises, plus `an array map is keyed by an integer, not a struct codec` and `an
--   array map is keyed by 4 bytes, not <n>`

---
-- Declares an LRU hash map in a program file.
-- @function bpf.map.lru_hash
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{key, value, entries}`, as `hash` takes
-- @treturn table the declared map
-- @raise as `hash` raises

---
-- Declares a per-CPU hash map in a program file, a value for each CPU under one key.
-- @function bpf.map.percpu_hash
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{key, value, entries}`, as `hash` takes
-- @treturn table the declared map
-- @raise as `hash` raises

---
-- Declares a per-CPU array map in a program file, a value for each CPU under each `u32` index.
-- @function bpf.map.percpu_array
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{key, value, entries}`, as `hash` takes, the key a format four bytes wide
-- @treturn table the declared map
-- @raise as `array` raises

---
-- Declares a longest-prefix-match map in a program file, which answers for an address the value of the
-- longest prefix that contains it.
-- @function bpf.map.lpm_trie
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{key, value, entries}`, as `hash` takes, the key a `struct` codec of 5 to 260 bytes,
--   the prefix's length in its first four and the address after them, and `entries` the prefixes it holds
-- @treturn table the declared map
-- @raise as `hash` raises, plus `a longest-prefix-match map is keyed by a struct codec of 5 to 260 bytes`
-- @usage
-- local prefix = struct{size = 8, fields = {
-- 	{name = "len", offset = 0, size = 4, signed = false},
-- 	{name = "addr", offset = 4, size = 4, signed = false, bigendian = true},
-- }}
-- local networks = map.lpm_trie("networks", {key = prefix, value = "I4", entries = 100000})

---
-- Declares a queue map in a program file, whose records a compiled function pushes and a kernel script
-- pops, first in first out.
-- @function bpf.map.queue
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{value, entries}`, as `hash` takes them, with no `key`
-- @treturn table the declared map, whose one method inside a compiled function is `push`
-- @raise what `hash` raises for the name, the value and the entries, plus `a queue map has no key`; and
--   where a compiled function uses it, `a push to '<name>' takes one value, not <n>`, `a map value is a
--   number here`, `the queue '<name>' holds a struct; its value is a table of its fields`, `a map value
--   has no field '<name>'`, `the map value lacks field '<name>'`, `the map value <n> does not fit
--   '<item>'`, `the map value field '<name>' <n> does not fit '<item>'`, those of `hash` that name `a map
--   key or value`, `a push stores a field whole, and <offset> is not a multiple of its <width> bytes`,
--   `'<name>' is a queue, which a compiled function only pushes to`, or `a queue has no method '<name>'
--   in a compiled function, which only pushes to it`

return map

