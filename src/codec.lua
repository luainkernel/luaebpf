--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--

---
-- Reads the spec of a map's key or value into a codec.
--
-- A spec is what a program file gives a constructor of `bpf.map` as `key` or `value`: a `string.pack`
-- format of one integer, or a codec `struct` builds. The codec this module reads from it is another
-- table, `luaebpf.codec.codec`, by which the compiler loads, stores and packs that key or value; the one
-- `struct` builds is called a `struct` codec here. For a spec that is neither, `scalar` and `record` answer
-- `nil`, and `bpf.map` raises the refusal, at the program file's line.
-- @module luaebpf.codec

local insn = require("luaebpf.insn")
local emit = require("luaebpf.emit")

local codec = {}

---
-- How the bytes of a map's key or value are read. A codec with no `fields` is an integer's, and one with
-- them a struct's.
-- @table luaebpf.codec.codec
-- @tfield integer size its size in bytes
-- @tfield boolean native whether it is in the kernel's byte order, the only one a map is read in; always
--   `true` for a struct, whose fields each say whether they are kept big-endian
-- @tfield[opt] string format the spec, for an integer alone
-- @tfield[opt] boolean signed whether the integer reads back signed, which one of 8 bytes does whatever its
--   format, as a Lua integer is signed; for an integer alone
-- @tfield[opt] table fields the entries of the `struct` layout by name, each
--   `{name, offset, size, signed, bigendian}`, and a bitfield's `{name, offset, size, signed, shift, mask}`,
--   for a struct alone
-- @tfield[opt] table order the same entries without the bitfields, in the order `codec:pack` of `struct`
--   takes their values, for a struct alone

local function measure(spec)
	local size = string.packsize(spec)
	return size, select("#", string.unpack(spec, ("\0"):rep(size))), string.unpack(spec, ("\xff"):rep(size))
end

-- padding packs as zeros, so all ones packs back whole only where the integer fills the spec
local function isinteger(spec, size, values, value)
	return values == 2 and math.type(value) == "integer" and string.pack(spec, value) == ("\xff"):rep(size)
end

-- an eBPF load and store take the kernel's byte order, and nothing here swaps; "=" or none names it there
local function isnative(spec, size)
	local order = emit.bigendian and ">" or "<"
	return string.pack(order .. spec:gsub("=", order), 1) == string.pack(order .. "I" .. size, 1)
end

---
-- Reads a `string.pack` format of one fixed-size integer, which fills the bytes the format takes.
-- @function luaebpf.codec.scalar
-- @param spec the spec
-- @treturn table|nil the codec, or `nil` where the spec is not such a format
function codec.scalar(spec)
	if type(spec) ~= "string" then
		return nil
	end
	-- protected, since a format Lua can size but not read back raises rather than answering
	local read, size, values, value = pcall(measure, spec)
	if not read or not isinteger(spec, size, values, value) then
		return nil
	end
	-- all ones comes back negative where the format is signed or as wide as a Lua integer
	return {format = spec, size = size, signed = value < 0, native = isnative(spec, size)}
end

---
-- Looks for a width that no eBPF load covers, which is any but 1, 2, 4 and 8 bytes.
-- @function luaebpf.codec.unreadable
-- @tparam table codec the codec `scalar` or `record` answered
-- @treturn integer|nil the width in bytes, an integer's own or a field's, or `nil` where every one is
--   covered; where several are not, which of them comes back is not settled
function codec.unreadable(codec)
	for _, field in pairs(codec.fields or {codec}) do
		if not insn.loadable(field.size) then
			return field.size
		end
	end
end

local function isstruct(spec)
	return type(spec) == "table" and spec.pack ~= nil and spec.layout ~= nil
end

-- a key packs its bitfields as padding, so only a value reads them
local function entries(layout, bitfields)
	local bits = bitfields and layout.bitfields or {}
	local all = table.move(layout.fields, 1, #layout.fields, 1, {})
	return table.move(bits, 1, #bits, #all + 1, all)
end

---
-- Reads a `struct` codec, whose layout says where every field sits and how wide it is. A table with a
-- `pack` and a `layout` is taken for one.
-- @function luaebpf.codec.record
-- @param spec the spec
-- @tparam boolean bitfields whether the layout's bitfields are among `fields`: a map's value reads them, and
--   a key packs them as padding, as `codec:pack` does
-- @treturn table|nil the codec, or `nil` where the spec is not a `struct` codec
function codec.record(spec, bitfields)
	if not isstruct(spec) then
		return nil
	end
	local fields = {}
	for _, field in ipairs(entries(spec.layout, bitfields)) do
		fields[field.name] = field
	end
	return {size = spec.size, fields = fields, order = spec.fields, native = true}
end

return codec

