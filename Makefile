#
# SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#

# the Lunatik checkout whose lua/ and lunatik_conf.h the tables and the loader are built from, and
# whose own targets build the copies, by default the one that mounts this tree at luaebpf/
LUNATIK ?= ..

LUA ?= lua5.5
LUA_PATH = $(shell $(LUA) -E -e 'print(package.path:match("([^;]*)/%?%.lua;"))')
LUA_CPATH = $(shell $(LUA) -E -e 'print(package.cpath:match("([^;]*)/%?%.so;"))')
LUAEBPF_INSTALL_PATH = ${LUA_PATH}/luaebpf
BIN_INSTALL_PATH = /usr/local/bin

# the suite's cases, the program files they compile and the lib.sh of LUNATIK they source, and the
# kernel scripts they run and require under a root not named luaebpf*, a name init.lua's searcher
# claims through the host's path
TESTS_INSTALL_PATH = /usr/local/share/luaebpf/tests
TESTS_SCRIPTS_INSTALL_PATH = /lib/modules/lua/tests_luaebpf
TESTS_SCRIPTS := $(filter-out %.bpf.lua %.host.lua,$(wildcard tests/*.lua))

HOSTCC ?= cc
RM = rm -f
MKDIR = mkdir -p -m 0755
INSTALL = install -o root -g root

# the flags Lunatik's Makefile builds lunatic with
LUNATIC_CFLAGS := -std=gnu99 -O2 -Wall -D_KERNEL -DLUA_USE_LINUX -I${LUNATIK} -I${LUNATIK}/lua

# what reading and rewriting a chunk takes from lua/, printed by bytecode.c built as lunatic
# is and as the CLI's Lua is, so a chunk lunatic writes loads in the CLI's Lua
TABLES := bytecode/kernel.lua bytecode/host.lua
TABLES_SRCS := bytecode.c ${LUNATIK}/lua/lopcodes.c

# luaebpf.loader: a C module of the CLI's Lua, built against lua/ as that Lua is, over libbpf
LOADER := loader.so
LOADER_CFLAGS := -std=gnu99 -O2 -Wall -fPIC -shared -DLUA_USE_LINUX -I${LUNATIK}/lua

# what luaebpf.standalone reads where Lunatik is not installed, copied here so install reads no checkout:
# lunatic, lunatik.class, lunatik.config and the kernel scripts
COPIES := standalone

.PHONY: all copies clean install uninstall tests_install tests_uninstall

all: ${TABLES} ${LOADER} copies

# phony: the checkout's make says whether lunatic and what autogen writes are up to date
copies:
	${MAKE} -C ${LUNATIK} bin/lunatic autogen
	${RM} -r ${COPIES}
	${MKDIR} ${COPIES} ${COPIES}/lunatik ${COPIES}/scripts ${COPIES}/scripts/linux
	install -m 0755 ${LUNATIK}/bin/lunatic ${COPIES}
	install -m 0644 ${LUNATIK}/autogen/lunatik/config.lua ${COPIES}/lunatik
	install -m 0644 ${LUNATIK}/common/class.lua ${LUNATIK}/lib/struct.lua ${COPIES}/scripts
	ln -s ../scripts/class.lua ${COPIES}/lunatik/class.lua
	install -m 0644 ${LUNATIK}/autogen/linux/*.lua ${COPIES}/scripts/linux

bytecode/kernel.lua: TABLES_CFLAGS := ${LUNATIC_CFLAGS}
bytecode/host.lua: TABLES_CFLAGS := -std=gnu99 -O2 -Wall -DLUA_USE_LINUX -I${LUNATIK}/lua
${TABLES}: ${TABLES_SRCS} $(wildcard ${LUNATIK}/lua/*.h) ${LUNATIK}/lunatik_conf.h
	${MKDIR} bytecode
	${HOSTCC} ${TABLES_CFLAGS} -o $@.bin ${TABLES_SRCS}
	./$@.bin > $@
	${RM} $@.bin

${LOADER}: loader.c $(wildcard ${LUNATIK}/lua/*.h)
	${HOSTCC} ${LOADER_CFLAGS} -o $@ $< -lbpf

clean:
	${RM} ${LOADER}
	${RM} -r bytecode ${COPIES}

install:
	${INSTALL} -D -m 0755 ${LOADER} ${LUA_CPATH}/luaebpf/loader.so
	${RM} -r ${LUAEBPF_INSTALL_PATH}
	${MKDIR} ${LUAEBPF_INSTALL_PATH}/bytecode ${LUAEBPF_INSTALL_PATH}/emit ${LUAEBPF_INSTALL_PATH}/lib/bpf
	${INSTALL} -m 0644 *.lua ${LUAEBPF_INSTALL_PATH}
	${INSTALL} -m 0644 ${TABLES} ${LUAEBPF_INSTALL_PATH}/bytecode
	${INSTALL} -m 0644 emit/*.lua ${LUAEBPF_INSTALL_PATH}/emit
	${INSTALL} -m 0644 lib/*.lua ${LUAEBPF_INSTALL_PATH}/lib
	${INSTALL} -m 0644 lib/bpf/*.lua ${LUAEBPF_INSTALL_PATH}/lib/bpf
	cp -r --preserve=mode,links ${COPIES} ${LUAEBPF_INSTALL_PATH}
	${INSTALL} -D -m 0755 bin/luaebpf ${BIN_INSTALL_PATH}/luaebpf

uninstall:
	${RM} ${BIN_INSTALL_PATH}/luaebpf
	${RM} -r ${LUAEBPF_INSTALL_PATH} ${LUA_CPATH}/luaebpf

tests_install:
	${RM} -r ${TESTS_INSTALL_PATH} ${TESTS_SCRIPTS_INSTALL_PATH}
	${MKDIR} ${TESTS_INSTALL_PATH} ${TESTS_SCRIPTS_INSTALL_PATH}
	${INSTALL} -m 0755 tests/*.sh ${TESTS_INSTALL_PATH}
	${INSTALL} -m 0644 ${LUNATIK}/tests/lib.sh ${TESTS_INSTALL_PATH}
	${INSTALL} -m 0644 tests/*.bpf.lua tests/*.host.lua ${TESTS_INSTALL_PATH}
	${INSTALL} -m 0644 ${TESTS_SCRIPTS} ${TESTS_SCRIPTS_INSTALL_PATH}

tests_uninstall:
	${RM} -r ${TESTS_INSTALL_PATH} ${TESTS_SCRIPTS_INSTALL_PATH}

