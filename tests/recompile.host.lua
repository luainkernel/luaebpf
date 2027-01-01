--
-- SPDX-FileCopyrightText: (c) 2026-2027 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Compiles scripts.bpf.lua three times in one process, for the scripts case (see scripts.sh).

local luaebpf = require("luaebpf")

local program, scripts, broken, object = table.unpack(arg)
local host, cpath = package.path, package.cpath
luaebpf.compile(program)
local ok, err = pcall(luaebpf.compile, program, nil, broken)
assert(not ok and err:find("module 'crater.class' not found", 1, true),
	"the compile of a directory lacking crater.class gave: " .. tostring(err))
assert(package.path == host, "the compile that raised left package.path as " .. package.path)
assert(package.cpath == cpath, "the compile that raised left package.cpath as " .. package.cpath)
local file = assert(io.open(object, "wb"))
assert(file:write((luaebpf.compile(program, nil, scripts))))
assert(file:close())

