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
local map_type = proto.script("linux.bpf").map_type

-- the map types a program file may declare, under the name of the constructor that declares them
local kinds = {hash = map_type.HASH, array = map_type.ARRAY, lru_hash = map_type.LRU_HASH,
	percpu_hash = map_type.PERCPU_HASH, percpu_array = map_type.PERCPU_ARRAY, queue = map_type.QUEUE}
-- the kinds whose maps array_map_alloc_check creates, keyed by INDEX bytes alone
local indexed = {array = true, percpu_array = true}

local MAXENTRIES <const> = 0xffffffff -- max_entries is a __u32
local INDEX      <const> = 4          -- array_map_alloc_check refuses any other key_size
local CALLER     <const> = 2          -- each constructor tail-calls declare, so this is its caller
local CHECK      <const> = CALLER + 1 -- a check declare calls is one frame below it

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

-- a struct codec, whose layout says where every field and every bitfield's load sits and how wide it is
local function record(spec)
	if type(spec) ~= "table" or spec.pack == nil or spec.layout == nil then
		return nil
	end
	local fields = {}
	for _, field in ipairs(spec.layout.fields) do
		fields[field.name] = field
	end
	for _, field in ipairs(spec.layout.bitfields or {}) do
		fields[field.name] = field
	end
	-- the integers pack takes, in its order, each where pack writes it
	local values = {}
	for _, field in ipairs(spec.fields) do
		table.insert(values, {offset = field.offset, size = field.size, signed = field.signed,
			bigendian = field.bigendian, format = (field.signed and "i" or "I") .. field.size})
	end
	return {size = spec.size, fields = fields, values = values, native = true}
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

-- a queue has no key, as queue_stack_map_alloc_check refuses any key_size but 0
local function keyof(kind, spec)
	if kind == "queue" then
		if spec.key ~= nil then
			error("a queue map has no key", CHECK)
		end
		return nil
	end
	local key = scalar(spec.key)
	if key == nil then
		error("a map key spec packs one value", CHECK)
	end
	return key
end

local function valueof(spec)
	local value = scalar(spec.value) or record(spec.value)
	if value == nil then
		error("a map value spec packs one value or is a struct codec", CHECK)
	end
	return value
end

local function readable(spec, key, value)
	local foreign = key and not key.native and spec.key or not value.native and spec.value
	if foreign then
		error(("a map is read in the kernel's byte order, not '%s'"):format(foreign), CHECK)
	end
	local width = key and unreadable(key) or unreadable(value)
	if width ~= nil then
		error(("a map reads 1, 2, 4 or 8 bytes at a time, not %d"):format(width), CHECK)
	end
end

local function sized(kind, key, entries)
	if indexed[kind] and key.size ~= INDEX then
		error(("an array map is keyed by %d bytes, not %d"):format(INDEX, key.size), CHECK)
	end
	if entries < 1 or entries > MAXENTRIES then
		error(("a map holds between 1 and %d entries, not %d"):format(MAXENTRIES, entries), CHECK)
	end
end

local function declare(kind, name, spec)
	named(kind, name, spec)
	local key, value = keyof(kind, spec), valueof(spec)
	readable(spec, key, value)
	sized(kind, key, spec.entries)
	local declared = maps.declare{name = name, type = kinds[kind], entries = spec.entries,
		key = key, value = value}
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
-- These constructors run in the body of a program file, under `lunatik bpf`, and declare a map
-- the object carries. A map needs a name whether or not a compiled function references it:
-- `lunatik run` creates the map and pins it at `/sys/fs/bpf/lunatik/<script>/<name>`, where a
-- kernel script opens it with the kernel's constructor of the same name, which takes the path and
-- the two specs, `map.hash(path, keyspec, valuespec)`, or for a queue the value's alone,
-- `map.queue(path, valuespec)`. The name `luaebpf_errors` is the compiler's, the map it counts a
-- program's errors in.
--
-- In a compiled function a map reads as a table: `m[k]` gives the value or nil, `m[k] = v`
-- inserts or replaces, `m[k] = nil` deletes. A lookup's value is used only after `if v then` tests
-- it, which is what the verifier requires of the pointer underneath; any other use is refused,
-- "'<name>' may be nil here; test it first". A lookup in an array within its entries always finds
-- a value, 0 where nothing was written. A key or a value its spec cannot pack, and an update or a
-- delete the map refuses, a full hash map, an index past an array, a delete from an array, stop
-- the program, which returns its error verdict, `XDP_ABORTED` or `TC_ACT_SHOT` where it names none.
-- A `struct` value spec gives a read-only
-- value read by field name, `v.ttl`, as the kernel module decodes such a value into a table keyed by
-- the layout's names, and a bitfield, `v.ihl`, as the codec's view reads it; an index into it is
-- refused, and so is a field wider than a byte on a kernel without efficient unaligned access, as a
-- packet read is.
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
-- A queue has no key, and a compiled function only appends to it, `q:push(...)`, with the values
-- its spec's `pack` takes: one integer for a scalar spec, one per field of a `struct` codec in the
-- order of its `fields`, a bitfield left zero, as `pack` leaves it. The push answers `true` when the
-- record was queued and `false` when the queue is full, and the program goes on either way; a value
-- its field cannot pack stops the program. Any other use of a queue is refused, and so is a push of
-- a `struct` field whose offset is not a multiple of its width.
-- @section declare

---
-- Declares a hash map in a program file, which `lunatik bpf` compiles.
-- @function bpf.map.hash
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{key, value, entries}`; `key` is a `string.pack` format of one fixed-size
--   integer, `value` is one of those or a `struct` codec, and `entries` is the map's capacity
-- @treturn table the declared map, a table proxy inside a compiled function
-- @raise `map.hash takes a name and a spec`, `a map name is a C identifier, not '<name>'`, `a
--   map key spec packs one value`, `a map value spec packs one value or is a struct codec`, `a
--   map is read in the kernel's byte order, not '<spec>'`, `a map reads 1, 2, 4 or 8 bytes at a
--   time, not <n>`, `a map holds between 1 and 4294967295 entries, not <n>`, `'<name>' is
--   declared twice`, or `'luaebpf_errors' is the map a program's errors are counted in`

---
-- Declares an array map in a program file, whose keys are its `u32` indices.
-- @function bpf.map.array
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{key, value, entries}`, as `hash` takes, the key four bytes wide
-- @treturn table the declared map
-- @raise as `hash` raises, plus `an array map is keyed by 4 bytes, not <n>`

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
-- @tparam table spec `{key, value, entries}`, as `hash` takes, the key four bytes wide
-- @treturn table the declared map
-- @raise as `array` raises

---
-- Declares a queue map in a program file, which a compiled function appends records to and a kernel
-- script pops them from, first in first out.
-- @function bpf.map.queue
-- @tparam string name what the object calls it, and what the loader pins it under
-- @tparam table spec `{value, entries}`, as `hash` takes them
-- @treturn table the declared map
-- @raise as `hash` raises but for the key's, plus `a queue map has no key`

return map

