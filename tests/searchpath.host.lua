--
-- SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
-- SPDX-License-Identifier: MIT OR GPL-2.0-only
--
-- Prints the directory the module arg[1] names is installed in, and fails unless the host's Lua finds
-- it (see common.sh, types.sh and object.sh).

print((assert(package.searchpath(arg[1], package.path .. ";" .. package.cpath)):match("^(.*)/")))

