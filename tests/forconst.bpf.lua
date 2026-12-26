--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Program file of the forconst case (see forconst.sh).

local corpus = require("tests_luaebpf.corpus")
local action = require("linux.xdp").action

local makers = {}

function makers.forward() return function(_) local s = 0 for i = 1, 5 do s = s + i end return s end end
---@diagnostic disable-next-line: count-down-loop
function makers.zerotrip() return function(_) local s = 7 for i = 1, 0 do s = s + i end return s end end
function makers.descending() return function(_) local s = 0 for i = 10, 1, -2 do s = s + i end return s end end
function makers.bigstep() return function(_) local s = 0 for i = 0, 10, 3 do s = s + i end return s end end
function makers.onestep() return function(_) local s = 0 for i = -3, 3 do s = s + i end return s end end
function makers.nested()
	return function(_)
		local s = 0
		for i = 1, 3 do
			for j = 1, 4 do
				s = s + i * j
			end
		end
		return s
	end
end
function makers.continue()
	return function(_)
		local s = 0
		for i = 1, 5 do
			if i == 3 then goto continue end
			s = s + i
			::continue::
		end
		return s
	end
end
function makers.escape()
	return function(_)
		local s = 0
		for i = 1, 5 do
			if i == 3 then goto done end
			s = s + i
		end
		::done::
		return s
	end
end

-- a name and the first, last and step of a loop whose distance, or step's magnitude, is past math.maxinteger
local wide = {
	{"unevenstep", math.mininteger, math.maxinteger, math.maxinteger},
	{"evenstep", math.mininteger, math.maxinteger, 0x5555555555555555},
	{"halfrange", math.mininteger, 0, math.maxinteger},
	{"minsteptwice", math.maxinteger, math.mininteger, math.mininteger},
	{"minsteponce", 0, -1, math.mininteger},
}

local function counter(first, last, step)
	return function(_)
		local passes = 0
		for _ = first, last, step do passes = passes + 1 end
		return passes
	end
end

local order = {"forward", "zerotrip", "descending", "bigstep", "onestep", "nested", "continue",
	"escape"}

local rows = corpus.new()
for _, op in ipairs(order) do
	rows:declare(op, makers[op](), action.PASS)
end
for _, loop in ipairs(wide) do
	rows:declare(loop[1], counter(table.unpack(loop, 2)), action.PASS)
end
rows:close()

