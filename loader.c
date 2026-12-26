/*
* SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
* SPDX-License-Identifier: MIT OR GPL-2.0-only
*/

/*
* luaebpf.loader: the libbpf half of `luaebpf run` and of `lunatik run`, a C module of the CLI's Lua.
* It opens a compiled program, pins the maps the program declares under the run's root, lists the
* object's programs, links a loaded program to a device, a TC one at the place the caller names,
* registers a scheduler's `struct_ops` maps, and pins each link, which keeps the program attached once
* the command has exited, opens a pinned link, which reads its id, its hook and its program and detaches
* it, and reads back a pinned map's entry and a device's tcx chain. For a new object of a running
* script, it reads what a pinned map is and what the object declares, loads the object keeping the maps
* the caller names, gives the links their new programs, and pins the rest of the maps. Every function
* answers nil and a message rather than raising, so the caller decides what to undo, a method of a link
* the kernel's reason alone, and only a wrong argument raises. A link and a program each hold a
* descriptor, which their `close` closes, as `<close>` and the collector do.
*/

#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include <lua.h>
#include <lauxlib.h>

/* below 1.0 a failed call answers an error pointer by default, which every NULL check here misses */
#if LIBBPF_MAJOR_VERSION < 1
#error "luaebpf.loader needs libbpf 1.0"
#endif

#define LUALOADER_OBJECT	"luaebpf.loader"
#define LUALOADER_LINK		"luaebpf.loader.link"
#define LUALOADER_PROGRAM	"luaebpf.loader.program"

/* the verifier's log of a rejected program, which the CLI prints as the error */
#define LUALOADER_LOGSIZE	(1 << 16)

/* the map an object counts the stops of its programs in, a name no map of a program file takes */
#define LUALOADER_ERRORS	"luaebpf_errors"

/* a scheduler attaches to no device, so its link's pin names none */
#define LUALOADER_SCHEDLINK	"%s/%s-link"

/* the section the compiler lays the line of each place a stop counts at in, whose map is pinned
 * beside the map of the counts under a name of a link's kind */
#define LUALOADER_PLACES	".data." LUALOADER_ERRORS
#define LUALOADER_LINES		"%s/" LUALOADER_ERRORS "-lines"

#define LUALOADER_TCX		"tcx/"

/* the "tcx/" sections, and the tcx options of bpf_link_create, are libbpf 1.3.0 */
#define LUALOADER_HASTCX	(LIBBPF_MAJOR_VERSION > 1 || \
	(LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION >= 3))

/* the flags a tcx attach names its place with, Linux 6.6's (include/uapi/linux/bpf.h), which a uapi
 * header older than the libbpf lacks */
#ifndef BPF_F_BEFORE
#define BPF_F_BEFORE		(1U << 3)
#define BPF_F_AFTER		(1U << 4)
#define BPF_F_LINK		(1U << 13)
#endif

/* BPF_TCX_INGRESS and BPF_TCX_EGRESS @ include/uapi/linux/bpf.h, which that header lacks too, and
 * no #ifndef tests an enumerator */
#define LUALOADER_INGRESS	46
#define LUALOADER_EGRESS	47

/* BPF_MPROG_MAX @ include/linux/bpf_mprog.h, the programs a tcx chain holds */
#define LUALOADER_CHAIN		64

/* the link type of tcx, and the head of struct bpf_link_info a tcx link fills, Linux 6.6's
 * (include/uapi/linux/bpf.h), which a uapi header older than the libbpf lacks */
#define LUALOADER_LINKTCX	11

typedef struct lualoader_linkinfo_s {
	__u32 type;
	__u32 id;
	__u32 prog_id;
	struct {
		__u32 ifindex;
		__u32 attach_type;
	} tcx __attribute__((aligned(8)));
} lualoader_linkinfo_t;

static const char *const lualoader_wheres[] = {"before", "after", NULL};
static const __u32 lualoader_flags[] = {BPF_F_BEFORE, BPF_F_AFTER};
static const char *const lualoader_hooks[] = {"ingress", "egress", NULL};
/* the hooks link takes, a link's as link:info spells them */
static const char *const lualoader_links[] = {"xdp", "ingress", "egress", NULL};
static const enum bpf_attach_type lualoader_attaches[] = {BPF_XDP, LUALOADER_INGRESS,
	LUALOADER_EGRESS};

/* the .struct_ops.link section is libbpf 1.2.0 */
#define LUALOADER_HASSTRUCTOPSLINK	(LIBBPF_MAJOR_VERSION > 1 || \
	(LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION >= 2))

typedef struct lualoader_s {
	struct bpf_object *object;
	char log[LUALOADER_LOGSIZE];
} lualoader_t;

/* where a link attaches: the device's index and the place the caller names */
typedef struct lualoader_target_s {
	int ifindex;
	__u32 flags;
	__u32 relative;
} lualoader_target_t;

typedef int (*lualoader_pin_t)(struct bpf_map *map, const char *path);

/* a link of an update, the program it runs, which a refused update gives back to it, the new one, and
 * what the kernel answered the last update of it */
typedef struct lualoader_link_s {
	const char *path;
	int fd;
	int old;
	int program;
	int err;
} lualoader_link_t;

static int lualoader_fail(lua_State *L, const char *format, ...)
{
	va_list args;

	lua_pushnil(L);
	va_start(args, format);
	lua_pushvfstring(L, format, args);
	va_end(args);
	return 2;
}

/* libbpf answers codes of its own above 4000, which strerror does not know */
static const char *lualoader_strerror(int err)
{
	static char message[128];

	libbpf_strerror(err, message, sizeof(message));
	return message;
}

#define lualoader_istcx(program)	\
	(strncmp(bpf_program__section_name(program), LUALOADER_TCX, strlen(LUALOADER_TCX)) == 0)

#define lualoader_isegress(program)	\
	(strcmp(bpf_program__section_name(program), LUALOADER_TCX "egress") == 0)

static inline void lualoader_setinteger(lua_State *L, const char *field, lua_Integer value)
{
	lua_pushinteger(L, value);
	lua_setfield(L, -2, field);
}

static inline void lualoader_setstring(lua_State *L, const char *field, const char *value)
{
	lua_pushstring(L, value);
	lua_setfield(L, -2, field);
}

/* a program's type and hook, or a link's, spelled as chain takes a hook */
static void lualoader_sethook(lua_State *L, int tcx, int egress)
{
	lualoader_setstring(L, "type", tcx ? "tcx" : "xdp");
	if (tcx)
		lualoader_setstring(L, "hook", lualoader_hooks[egress]);
}

/* -1 until the caller opens the descriptor, whose owner exists first, so no raise leaves it open */
static int *lualoader_newfd(lua_State *L, const char *class)
{
	int *fd = lua_newuserdatauv(L, sizeof(int), 0);

	*fd = -1;
	luaL_setmetatable(L, class);
	return fd;
}

static int lualoader_checkfd(lua_State *L, int ix, const char *class)
{
	int fd = *(int *)luaL_checkudata(L, ix, class);

	luaL_argcheck(L, fd >= 0, ix, "closed");
	return fd;
}

static int lualoader_close(lua_State *L)
{
	int *fd = luaL_checkudata(L, 1, lua_tostring(L, lua_upvalueindex(1))); /* lualoader_newclass */

	if (*fd >= 0)
		close(*fd);
	*fd = -1;
	return 0;
}

#define lualoader_isstructops(map)	(bpf_map__type(map) == BPF_MAP_TYPE_STRUCT_OPS)

static inline int lualoader_readinfo(int fd, void *info, __u32 size)
{
	memset(info, 0, size); /* the kernel reads an info's pointers before it fills it */
	return bpf_obj_get_info_by_fd(fd, info, &size);
}

/* the info of what the path pins, or nil and a message pushed and their count answered */
static int lualoader_readpin(lua_State *L, const char *path, void *info, __u32 size)
{
	int fd = bpf_obj_get(path), err;

	if (fd < 0)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	err = lualoader_readinfo(fd, info, size);
	close(fd);
	if (err != 0)
		return lualoader_fail(L, "couldn't read %s: %s", path, lualoader_strerror(err));
	return 0;
}

#define lualoader_isdeclared(map)	\
	(!bpf_map__is_internal(map) && strcmp(bpf_map__name(map), LUALOADER_ERRORS) != 0)

static void lualoader_pushmap(lua_State *L, const struct bpf_map_info *info)
{
	lua_createtable(L, 0, 6);
	lualoader_setinteger(L, "type", info->type);
	lualoader_setinteger(L, "key", info->key_size);
	lualoader_setinteger(L, "value", info->value_size);
	lualoader_setinteger(L, "entries", info->max_entries);
	lualoader_setinteger(L, "flags", info->map_flags);
}

static void lualoader_pushdeclared(lua_State *L, const struct bpf_map *map)
{
	struct bpf_map_info info = {.type = bpf_map__type(map), .key_size = bpf_map__key_size(map),
		.value_size = bpf_map__value_size(map), .max_entries = bpf_map__max_entries(map),
		.map_flags = bpf_map__map_flags(map)};

	lualoader_pushmap(L, &info);
	lualoader_setstring(L, "name", bpf_map__name(map));
}

/* 0, or 2 with nil and the message pushed */
static int lualoader_pinlink(lua_State *L, int program, int ifindex, enum bpf_attach_type type,
	const struct bpf_link_create_opts *opts, const char *path, const char *name)
{
	int link, err;

	if ((link = bpf_link_create(program, ifindex, type, opts)) < 0)
		return lualoader_fail(L, "couldn't attach %s: %s", name, lualoader_strerror(link));
	err = bpf_obj_pin(link, path);
	close(link); /* its pin holds the link, or the close detaches it */
	if (err != 0)
		return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(err));
	return 0;
}

static int lualoader_open(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	lualoader_t *loader = lua_newuserdatauv(L, sizeof(lualoader_t), 0);
	LIBBPF_OPTS(bpf_object_open_opts, opts, .kernel_log_buf = loader->log,
		.kernel_log_size = sizeof(loader->log));
	struct bpf_program *program;

	loader->object = NULL; /* the metatable arms __gc before the open answers */
	loader->log[0] = '\0';
	luaL_setmetatable(L, LUALOADER_OBJECT);
	loader->object = bpf_object__open_file(path, &opts);
	if (loader->object == NULL)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	bpf_object__for_each_program(program, loader->object) {
		/* below 1.3.0 libbpf reads no program type from the section, and the load fails with EINVAL */
		if (!LUALOADER_HASTCX && lualoader_istcx(program))
			return lualoader_fail(L, "tcx needs libbpf 1.3.0");
		/* below 1.2.0 libbpf skips .struct_ops.link, and scheduler finds no map to answer by */
		if (!LUALOADER_HASSTRUCTOPSLINK && bpf_program__type(program) == BPF_PROG_TYPE_STRUCT_OPS)
			return lualoader_fail(L, "sched_ext needs libbpf 1.2.0");
	}
	return 1;
}

static int lualoader_gc(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);

	bpf_object__close(loader->object);
	return 0;
}

/* pin is bpf_map__set_pin_path before the load, which adopts what each path pins or creates the map
 * and pins it there, and bpf_map__pin after it, which leaves a map pinned at its path as it is */
static int lualoader_pinmaps(lua_State *L, lualoader_t *loader, const char *root, lualoader_pin_t pin)
{
	struct bpf_map *lines = bpf_object__find_map_by_name(loader->object, LUALOADER_PLACES);
	struct bpf_map *map;

	bpf_object__for_each_map(map, loader->object) {
		const char *path;
		int err;

		if (map == lines)
			path = lua_pushfstring(L, LUALOADER_LINES, root);
		/* .data, which no script opens, and whose dotted name bpffs refuses */
		else if (bpf_map__is_internal(map))
			continue;
		else
			path = lua_pushfstring(L, "%s/%s", root, bpf_map__name(map));
		if ((err = pin(map, path)) != 0)
			return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(err));
		lua_pop(L, 1);
	}
	return 0;
}

/* the declared maps the names at ix list, which the load adopts from their pins under the root, the
 * object's other maps left with no pin, which libbpf creates unpinned */
static int lualoader_adopt(lua_State *L, lualoader_t *loader, const char *root, int ix)
{
	lua_Integer i, n;

	luaL_checktype(L, ix, LUA_TTABLE);
	n = luaL_len(L, ix);
	for (i = 1; i <= n; i++) {
		const char *name, *path;
		struct bpf_map *map;

		lua_geti(L, ix, i);
		if ((name = lua_tostring(L, -1)) == NULL)
			return luaL_argerror(L, ix, "a map's name is a string");
		if ((map = bpf_object__find_map_by_name(loader->object, name)) == NULL)
			return lualoader_fail(L, "the object has no map %s", name);
		path = lua_pushfstring(L, "%s/%s", root, name);
		if (bpf_map__set_pin_path(map, path) != 0)
			return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(errno));
		lua_pop(L, 2);
	}
	return 0;
}

/***
* Loads the object, the verifier's check included. Without `names`, every map the root takes is
* adopted from its pin there, or created and pinned there. With it, the maps it names are adopted
* from their pins and every other map is created unpinned, the map of the counts and the lines of
* its places among them, so a refused load leaves the root as it was.
* @function load
* @tparam string root the script's root
* @tparam[opt] table names the names of the maps the program file declares to adopt
* @treturn boolean true, or nil and a message, the verifier's log or `the object has no map <name>`
*   among them
*/
static int lualoader_load(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	/* the emitter writes no pinning attribute, so pin_root_path would reach no map */
	int ret = lua_isnoneornil(L, 3) ? lualoader_pinmaps(L, loader, root, bpf_map__set_pin_path) :
		lualoader_adopt(L, loader, root, 3);

	if (ret != 0)
		return ret;
	/* with a buffer and no log level, libbpf retries a failed load verbosely into the buffer */
	if (bpf_object__load(loader->object) != 0)
		return lualoader_fail(L, "%s", loader->log[0] != '\0' ? loader->log : lualoader_strerror(errno));
	lua_pushboolean(L, 1);
	return 1;
}

static void lualoader_checkplace(lua_State *L, int ix, lualoader_target_t *target)
{
	if (lua_isnoneornil(L, ix))
		return;
	target->flags = lualoader_flags[luaL_checkoption(L, ix, NULL, lualoader_wheres)];
	if ((target->relative = (__u32)luaL_optinteger(L, ix + 1, 0)) != 0)
		target->flags |= BPF_F_LINK;
}

/* the program's id, or 0 before its load, which leaves it no descriptor to read */
static __u32 lualoader_programid(int program)
{
	struct bpf_prog_info info;

	return lualoader_readinfo(program, &info, sizeof(info)) == 0 ? info.id : 0;
}

/***
* Attaches a program to the device at the hook, and pins the link at the path.
* @function link
* @tparam program program the program, as `programs` or `link:program` answers it
* @tparam string hook `"xdp"`, `"ingress"` or `"egress"`, the last two only with libbpf 1.3.0
* @tparam string device the device's name
* @tparam string path the link's pin
* @tparam[opt] string where `"before"` or `"after"`; without it, the program attaches last
* @tparam[opt] integer relative the id of the link `where` names; without it, first or last
* @treturn boolean true, or nil and a message, `an XDP program takes no place` among them
*/
static int lualoader_link(lua_State *L)
{
	int program = lualoader_checkfd(L, 1, LUALOADER_PROGRAM);
	int hook = luaL_checkoption(L, 2, NULL, lualoader_links);
	const char *device = luaL_checkstring(L, 3);
	const char *path = luaL_checkstring(L, 4);
	lualoader_target_t target = {0};
	LIBBPF_OPTS(bpf_link_create_opts, opts);
	const char *name;
	int err;

	lualoader_checkplace(L, 5, &target);
	/* pushed after checkplace, or it would sit at the index an omitted where is read from */
	name = lua_pushfstring(L, "program %I", (lua_Integer)lualoader_programid(program));
	if ((target.ifindex = (int)if_nametoindex(device)) == 0)
		return lualoader_fail(L, "couldn't find device %s", device);
	if (hook == 0 && target.flags != 0)
		return lualoader_fail(L, "couldn't attach %s: an XDP program takes no place", name);
#if LUALOADER_HASTCX
	opts.flags = target.flags;
	opts.tcx.relative_id = target.relative;
#else
	if (hook != 0)
		return lualoader_fail(L, "tcx needs libbpf 1.3.0");
#endif
	err = lualoader_pinlink(L, program, target.ifindex, lualoader_attaches[hook], &opts, path, name);
	if (err != 0)
		return err;
	lua_pushboolean(L, 1);
	return 1;
}

/* whether the object carries a struct_ops map, a scheduler the CLI registers with no device */
static int lualoader_scheduler(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	struct bpf_map *map;

	bpf_object__for_each_map(map, loader->object)
		if (lualoader_isstructops(map)) {
			lua_pushboolean(L, 1);
			return 1;
		}
	lua_pushboolean(L, 0);
	return 1;
}

/* registers every struct_ops map and pins its link, which holds the scheduler once the command has
 * exited, the way link pins a program's; the kernel attaches a scheduler to no device */
static int lualoader_register(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	struct bpf_map *map;

	bpf_object__for_each_map(map, loader->object) {
		const char *name, *path;
		struct bpf_link *link;
		int err;

		if (!lualoader_isstructops(map))
			continue;
		name = bpf_map__name(map);
		path = lua_pushfstring(L, LUALOADER_SCHEDLINK, root, name);
		link = bpf_map__attach_struct_ops(map);
		if (link == NULL)
			return lualoader_fail(L, "couldn't register %s: %s", name, lualoader_strerror(errno));
		err = bpf_link__pin(link, path);
		bpf_link__destroy(link); /* closes the link: its pin holds it, or the close unregisters it */
		if (err != 0)
			return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(err));
		lua_pop(L, 1);
	}
	lua_pushboolean(L, 1);
	return 1;
}

/***
* Opens a pinned link. The open tells no kind, so a map's pin opens too: `info` and `program` then read
* the head of the map's own info as a link's, and `update` and `detach` answer the kernel's refusal.
* @function openlink
* @tparam string path the link's pin
* @treturn link the link, or nil and a message
*/
static int lualoader_openlink(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	int *link = lualoader_newfd(L, LUALOADER_LINK);

	if ((*link = bpf_obj_get(path)) < 0)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	return 1;
}

/***
* Reads what the link is: its id, its kind, its hook and the program it runs.
* @function link:info
* @treturn table `{id = <id>, type = <"xdp" or "tcx">, hook = <"ingress" or "egress">, program = <id>}`,
*   `type` nil for a link of another kind and `hook` for one not tcx, or nil and the reason
*/
static int lualoader_linkinfo(lua_State *L)
{
	int link = lualoader_checkfd(L, 1, LUALOADER_LINK);
	lualoader_linkinfo_t info;

	if (lualoader_readinfo(link, &info, sizeof(info)) != 0)
		return lualoader_fail(L, "%s", lualoader_strerror(errno));
	lua_createtable(L, 0, 4);
	lualoader_setinteger(L, "id", info.id);
	if (info.type == BPF_LINK_TYPE_XDP || info.type == LUALOADER_LINKTCX)
		lualoader_sethook(L, info.type == LUALOADER_LINKTCX, info.tcx.attach_type == LUALOADER_EGRESS);
	lualoader_setinteger(L, "program", info.prog_id);
	return 1;
}

/***
* Opens the program the link runs, which stays loaded until the object closes. It opens the program by
* its id, which takes `CAP_SYS_ADMIN`.
* @function link:program
* @treturn program the program, or nil and the reason
*/
static int lualoader_linkprogram(lua_State *L)
{
	int link = lualoader_checkfd(L, 1, LUALOADER_LINK);
	int *program = lualoader_newfd(L, LUALOADER_PROGRAM);
	lualoader_linkinfo_t info;

	if (lualoader_readinfo(link, &info, sizeof(info)) != 0 ||
	    (*program = bpf_prog_get_fd_by_id(info.prog_id)) < 0)
		return lualoader_fail(L, "%s", lualoader_strerror(errno));
	return 1;
}

/* what a call on a held descriptor answers: true, or nil and the kernel's reason */
static int lualoader_answer(lua_State *L, int err)
{
	if (err != 0)
		return lualoader_fail(L, "%s", lualoader_strerror(err));
	lua_pushboolean(L, 1);
	return 1;
}

/***
* Gives the link the program in place of the one it runs.
* @function link:update
* @tparam program program the program, as `programs` or `link:program` answers it
* @treturn boolean true, or nil and the reason
*/
static int lualoader_linkupdate(lua_State *L)
{
	int link = lualoader_checkfd(L, 1, LUALOADER_LINK);
	int program = lualoader_checkfd(L, 2, LUALOADER_PROGRAM);

	return lualoader_answer(L, bpf_link_update(link, program, NULL));
}

/***
* Detaches the link in the call, whoever else holds it: the release an unlinked pin leaves detaches
* from a work item (bpf_link_put).
* @function link:detach
* @treturn boolean true, or nil and the reason
*/
static int lualoader_linkdetach(lua_State *L)
{
	return lualoader_answer(L, bpf_link_detach(lualoader_checkfd(L, 1, LUALOADER_LINK)));
}

/* the program under a descriptor of its own, which outlives the object, or -1 and errno */
static int lualoader_pushprogram(lua_State *L, int program)
{
	int *fd = lualoader_newfd(L, LUALOADER_PROGRAM);

	return *fd = fcntl(program, F_DUPFD_CLOEXEC, 0);
}

/***
* Lists the object's programs, in its order.
* @function programs
* @treturn table `{name = <name>, type = <"xdp" or "tcx">, hook = <"ingress" or "egress">, id = <id>,
*   program = <program>}` for each, the type and the hook read from its section, `hook` nil for one not
*   tcx, and `id` and `program` nil until the object is loaded, or nil and a message
*/
static int lualoader_programs(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	struct bpf_program *program;
	lua_Integer n = 0;

	lua_newtable(L);
	bpf_object__for_each_program(program, loader->object) {
		const char *name = bpf_program__name(program);
		__u32 id = lualoader_programid(bpf_program__fd(program));

		lua_createtable(L, 0, 5);
		lualoader_setstring(L, "name", name);
		lualoader_sethook(L, lualoader_istcx(program), lualoader_isegress(program));
		if (id != 0) {
			if (lualoader_pushprogram(L, bpf_program__fd(program)) < 0)
				return lualoader_fail(L, "couldn't open %s: %s", name, lualoader_strerror(errno));
			lua_setfield(L, -2, "program");
			lualoader_setinteger(L, "id", id);
		}
		lua_rawseti(L, -2, ++n);
	}
	return 1;
}

/***
* Lists the maps the program file declares, in the object's order: neither the map of the counts and
* the lines of its places nor the object's internal maps.
* @function maps
* @treturn table `{name = <name>, type = <map type>, key = <bytes>, value = <bytes>, entries = <count>,
*   flags = <map flags>}` for each, the fields `mapinfo` answers
*/
static int lualoader_maps(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	struct bpf_map *map;
	lua_Integer n = 0;

	lua_newtable(L);
	bpf_object__for_each_map(map, loader->object)
		if (lualoader_isdeclared(map)) {
			lualoader_pushdeclared(L, map);
			lua_rawseti(L, -2, ++n);
		}
	return 1;
}

/* a string of the entry on the top of the stack, which the entry keeps */
static const char *lualoader_checkfield(lua_State *L, int ix, const char *field)
{
	int type = lua_getfield(L, -1, field);
	const char *value;

	luaL_argcheck(L, type == LUA_TSTRING, ix, "a link names its pin and its program");
	value = lua_tostring(L, -1);
	lua_pop(L, 1);
	return value;
}

/* the paths and the new programs of the links at ix, which nothing opens yet */
static int lualoader_checklinks(lua_State *L, lualoader_t *loader, int ix, lualoader_link_t *links, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		int type = lua_geti(L, ix, i + 1);
		const char *name;
		const struct bpf_program *program;

		luaL_argcheck(L, type == LUA_TTABLE, ix, "a link names its pin and its program");
		links[i].path = lualoader_checkfield(L, ix, "pin");
		name = lualoader_checkfield(L, ix, "program");
		lua_pop(L, 1);
		if ((program = bpf_object__find_program_by_name(loader->object, name)) == NULL)
			return lualoader_fail(L, "the object has no %s", name);
		links[i].program = bpf_program__fd(program);
	}
	return 0;
}

/* each link and the program it runs, held so a refused update has it to give back */
static int lualoader_openlinks(lua_State *L, lualoader_link_t *links, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		lualoader_linkinfo_t info;

		if ((links[i].fd = bpf_obj_get(links[i].path)) < 0 ||
		    lualoader_readinfo(links[i].fd, &info, sizeof(info)) != 0 ||
		    (links[i].old = bpf_prog_get_fd_by_id(info.prog_id)) < 0)
			return lualoader_fail(L, "couldn't open %s: %s", links[i].path,
				lualoader_strerror(errno));
	}
	return 0;
}

/* the index of the link the kernel refuses, as one whose device went away, or n; the links updated
 * before it take their old programs back, the last first, before anything that can raise */
static int lualoader_updatelinks(lualoader_link_t *links, int n)
{
	int refused, i;

	for (refused = 0; refused < n; refused++) {
		lualoader_link_t *link = &links[refused];

		if ((link->err = bpf_link_update(link->fd, link->program, NULL)) != 0)
			break;
	}
	for (i = refused - 1; refused < n && i >= 0; i--)
		links[i].err = bpf_link_update(links[i].fd, links[i].old, NULL);
	return refused;
}

/* the refusal of the link at refused, and each link before it the kernel did not give its old program */
static int lualoader_failupdate(lua_State *L, const lualoader_link_t *links, int refused)
{
	int i;

	lua_pushnil(L);
	lua_pushfstring(L, "couldn't update %s: %s", links[refused].path,
		lualoader_strerror(links[refused].err));
	for (i = refused - 1; i >= 0; i--)
		if (links[i].err != 0) {
			lua_pushfstring(L, ", and %s keeps the new program: %s", links[i].path,
				lualoader_strerror(links[i].err));
			lua_concat(L, 2);
		}
	return 2;
}

static void lualoader_closelinks(lualoader_link_t *links, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		if (links[i].fd >= 0)
			close(links[i].fd);
		if (links[i].old >= 0)
			close(links[i].old);
	}
}

/***
* Gives each link its program of this loaded object, in place, in the sequence's order. Every pin is
* opened, and the program each link runs held, before the first link is updated; where the kernel
* refuses one, the links updated before it take their old programs back, the last first.
* @function update
* @tparam table links `{pin = <a link's pin>, program = <the name of a program of the object>}` for each
* @treturn boolean true, or nil and a message, `couldn't update <path>: <reason>` followed by
*   `, and <path> keeps the new program: <reason>` for each link the kernel does not give back its old
*   program
*/
static int lualoader_update(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	lualoader_link_t *links;
	int n, i, ret, refused;

	luaL_checktype(L, 2, LUA_TTABLE);
	refused = n = (int)luaL_len(L, 2);
	links = lua_newuserdatauv(L, n * sizeof(lualoader_link_t), 0);
	for (i = 0; i < n; i++)
		links[i].fd = links[i].old = -1;
	if ((ret = lualoader_checklinks(L, loader, 2, links, n)) == 0 &&
	    (ret = lualoader_openlinks(L, links, n)) == 0)
		refused = lualoader_updatelinks(links, n);
	lualoader_closelinks(links, n);
	if (ret != 0)
		return ret;
	if (refused < n)
		return lualoader_failupdate(L, links, refused);
	lua_pushboolean(L, 1);
	return 1;
}

/***
* Pins under the root each map of this loaded object that the root takes and that has no pin yet,
* under the name `load` gives it: the maps a load with `names` created.
* @function pin
* @tparam string root the script's root
* @treturn boolean true, or nil and a message
*/
static int lualoader_pin(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	int ret = lualoader_pinmaps(L, loader, root, bpf_map__pin);

	if (ret != 0)
		return ret;
	lua_pushboolean(L, 1);
	return 1;
}

#if LUALOADER_HASTCX
static void lualoader_pushchain(lua_State *L, const __u32 *programs, const __u32 *links, __u32 count)
{
	__u32 i;

	lua_createtable(L, (int)count, 0);
	for (i = 0; i < count; i++) {
		lua_createtable(L, 0, 2);
		lualoader_setinteger(L, "program", programs[i]);
		/* bpf_mprog_query @ kernel/bpf/mprog.c writes 0 for a program attached with no link */
		if (links[i] != 0)
			lualoader_setinteger(L, "link", links[i]);
		lua_rawseti(L, -2, (lua_Integer)i + 1);
	}
}

/***
* Reads a device's tcx chain at a hook, in the order the hook runs it; only with libbpf 1.3.0.
* @function chain
* @tparam string device the device's name
* @tparam string hook `"ingress"` or `"egress"`
* @treturn table `{program = <id>, link = <id>}` for each program, `link` nil for one attached with
*   no link, or nil and a message
*/
static int lualoader_chain(lua_State *L)
{
	const char *device = luaL_checkstring(L, 1);
	int hook = luaL_checkoption(L, 2, NULL, lualoader_hooks);
	unsigned int ifindex = if_nametoindex(device);
	__u32 programs[LUALOADER_CHAIN], links[LUALOADER_CHAIN];
	LIBBPF_OPTS(bpf_prog_query_opts, query, .prog_ids = programs, .link_ids = links,
		.count = LUALOADER_CHAIN);
	int err;

	if (ifindex == 0)
		return lualoader_fail(L, "couldn't find device %s", device);
	if ((err = bpf_prog_query_opts((int)ifindex, lualoader_attaches[hook + 1], &query)) != 0)
		return lualoader_fail(L, "couldn't read %s's tcx %s: %s", device, lualoader_hooks[hook],
			lualoader_strerror(err));
	lualoader_pushchain(L, programs, links, query.count);
	return 1;
}
#endif

#define lualoader_ispercpu(type)	\
	((type) == BPF_MAP_TYPE_PERCPU_ARRAY || (type) == BPF_MAP_TYPE_PERCPU_HASH ||	\
	(type) == BPF_MAP_TYPE_LRU_PERCPU_HASH || (type) == BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE)

/* nil, the message and the error number, as io.open answers, which tells a path that pins nothing */
static int lualoader_failerrno(lua_State *L, const char *format, const char *path, int err)
{
	lualoader_fail(L, format, path, lualoader_strerror(err));
	lua_pushinteger(L, err);
	return 3;
}

/* the entry in a buffer of that size, which the stack holds, or NULL and errno */
static const char *lualoader_readentry(lua_State *L, int map, __u32 index, size_t size)
{
	char *entry = lua_newuserdatauv(L, size, 0);

	return bpf_map_lookup_elem(map, &index, entry) == 0 ? entry : NULL;
}

static int lualoader_pushcpus(lua_State *L, int map, const char *path, __u32 index, __u32 size)
{
	/* round_up(value_size, 8), as bpf_map_value_size @ kernel/bpf/syscall.c spaces the CPUs' values */
	size_t stride = (size + 7) & ~7U;
	int ncpus = libbpf_num_possible_cpus(), cpu;
	const char *entry;

	if (ncpus < 0)
		return lualoader_failerrno(L, "couldn't count the CPUs of %s: %s", path, -ncpus);
	if ((entry = lualoader_readentry(L, map, index, stride * ncpus)) == NULL)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	lua_createtable(L, ncpus, 0);
	for (cpu = 0; cpu < ncpus; cpu++) {
		lua_pushlstring(L, entry + stride * cpu, size);
		lua_rawseti(L, -2, cpu + 1);
	}
	return 1;
}

/* the bytes of the entry at the index of the map, or a sequence of each possible CPU's */
static int lualoader_entry(lua_State *L, int map, const char *path, __u32 index)
{
	struct bpf_map_info info;
	const char *entry;

	if (lualoader_readinfo(map, &info, sizeof(info)) != 0)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	if (lualoader_ispercpu(info.type))
		return lualoader_pushcpus(L, map, path, index, info.value_size);
	if ((entry = lualoader_readentry(L, map, index, info.value_size)) == NULL)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	lua_pushlstring(L, entry, info.value_size);
	return 1;
}

static int lualoader_lookup(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	__u32 index = (__u32)luaL_checkinteger(L, 2);
	int map = bpf_obj_get(path), ret;

	if (map < 0)
		return lualoader_failerrno(L, "couldn't open %s: %s", path, errno);
	ret = lualoader_entry(L, map, path, index);
	close(map);
	return ret;
}

/***
* Reads what a pinned map is.
* @function mapinfo
* @tparam string path the map's pin
* @treturn table `{type = <map type>, key = <bytes>, value = <bytes>, entries = <count>, flags = <map
*   flags>}`, or nil and a message
*/
static int lualoader_mapinfo(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	struct bpf_map_info info;
	int ret = lualoader_readpin(L, path, &info, sizeof(info));

	if (ret != 0)
		return ret;
	lualoader_pushmap(L, &info);
	return 1;
}

static const luaL_Reg lualoader_mt[] = {
	{"load", lualoader_load},
	{"scheduler", lualoader_scheduler},
	{"register", lualoader_register},
	{"programs", lualoader_programs},
	{"maps", lualoader_maps},
	{"update", lualoader_update},
	{"pin", lualoader_pin},
	{"__gc", lualoader_gc},
	{NULL, NULL}
};

static const luaL_Reg lualoader_lib[] = {
	{"open", lualoader_open},
	{"link", lualoader_link},
	{"openlink", lualoader_openlink},
	{"lookup", lualoader_lookup},
	{"mapinfo", lualoader_mapinfo},
#if LUALOADER_HASTCX
	{"chain", lualoader_chain},
#endif
	{NULL, NULL}
};

static const luaL_Reg lualoader_link_mt[] = {
	{"info", lualoader_linkinfo},
	{"program", lualoader_linkprogram},
	{"update", lualoader_linkupdate},
	{"detach", lualoader_linkdetach},
	{"close", lualoader_close},
	{"__close", lualoader_close},
	{"__gc", lualoader_close},
	{NULL, NULL}
};

static const luaL_Reg lualoader_program_mt[] = {
	{"close", lualoader_close},
	{"__close", lualoader_close},
	{"__gc", lualoader_close},
	{NULL, NULL}
};

/* each function takes its class's name as an upvalue, which lualoader_close checks a link or a program by */
static void lualoader_newclass(lua_State *L, const char *name, const luaL_Reg *functions)
{
	luaL_newmetatable(L, name);
	lua_pushstring(L, name);
	luaL_setfuncs(L, functions, 1);
	lua_pushvalue(L, -1);
	lua_setfield(L, -2, "__index");
	lua_pop(L, 1);
}

int luaopen_luaebpf_loader(lua_State *L)
{
	lualoader_newclass(L, LUALOADER_OBJECT, lualoader_mt);
	lualoader_newclass(L, LUALOADER_LINK, lualoader_link_mt);
	lualoader_newclass(L, LUALOADER_PROGRAM, lualoader_program_mt);
	luaL_newlib(L, lualoader_lib);
	return 1;
}

