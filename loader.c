/*
* SPDX-FileCopyrightText: (c) 2026 Ring Zero Desenvolvimento de Software LTDA
* SPDX-License-Identifier: MIT OR GPL-2.0-only
*/

/*
* luaebpf.loader: the libbpf half of `lunatik run`, a C module of the CLI's Lua. It opens a
* script's compiled program, pins the maps the program declares under the script's root, attaches
* every program to a device, a TC one at the place the CLI names, and pins each link, which keeps
* the program attached once the command has exited, and reads back a pinned map's entry, a pinned
* link's id and a device's tcx chain. A new object of a running script replaces the programs of
* its pinned links in place, keeping the maps that match the running ones. Every function answers
* nil and a message rather than raising, so the CLI decides what to undo.
*/

#include <dirent.h>
#include <errno.h>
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

/* the verifier's log of a rejected program, which the CLI prints as the error */
#define LUALOADER_LOGSIZE	(1 << 16)

/* bpffs refuses a dot in a name (bpf_lookup), and a map name is a C identifier, so a hyphen tells
 * a link's pin from a map's */
#define LUALOADER_LINKSUFFIX	"-link"
#define LUALOADER_LINK		"%s/%s" LUALOADER_LINKSUFFIX

/* the section the compiler lays the line of each place a stop counts at in, whose map is pinned
 * beside the map of the counts under a name of a link's kind */
#define LUALOADER_ERRORS	"luaebpf_errors"
#define LUALOADER_PLACES	".data." LUALOADER_ERRORS
#define LUALOADER_LINES		"%s/" LUALOADER_ERRORS "-lines"

#define LUALOADER_TCX		"tcx/"

/* bpf_program__attach_tcx, and the "tcx/" sections it attaches, are libbpf 1.3.0 */
#define LUALOADER_HASTCX	(LIBBPF_MAJOR_VERSION > 1 || \
	(LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION >= 3))

/* the flags a tcx attach names its place with, Linux 6.6's (include/uapi/linux/bpf.h), which a uapi
 * header older than the libbpf lacks */
#ifndef BPF_F_BEFORE
#define BPF_F_BEFORE		(1U << 3)
#define BPF_F_AFTER		(1U << 4)
#define BPF_F_LINK		(1U << 13)
#endif

/* BPF_MPROG_MAX @ include/linux/bpf_mprog.h, the programs a tcx chain holds */
#define LUALOADER_CHAIN		64

static const char *const lualoader_wheres[] = {"before", "after", NULL};
static const __u32 lualoader_flags[] = {BPF_F_BEFORE, BPF_F_AFTER};

/* BPF_LINK_TYPE_TCX and the head of struct bpf_link_info as uapi 6.6 lays it out for a tcx link
 * (include/uapi/linux/bpf.h), which the host's <linux/bpf.h> can predate */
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

typedef struct lualoader_s {
	struct bpf_object *object;
	char log[LUALOADER_LOGSIZE];
} lualoader_t;

/* the place the caller names, and the program attached last at each hook, which the next goes after */
typedef struct lualoader_place_s {
	__u32 flags;
	__u32 relative;
	const struct bpf_program *previous[2];
} lualoader_place_t;

/* a link pinned under a script's root, the program it runs, which a failed update gives back to it,
 * and the program of the new object that replaces that one */
typedef struct lualoader_link_s {
	const char *path;
	int fd;
	int old;
	struct bpf_program *program;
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

#if LUALOADER_HASTCX
static struct bpf_link *lualoader_attachtcx(const struct bpf_program *program, int ifindex,
	lualoader_place_t *place)
{
	const struct bpf_program **previous = &place->previous[lualoader_isegress(program)];
	LIBBPF_OPTS(bpf_tcx_opts, opts);
	struct bpf_link *link;

	/* programs each put first, or each after one link, run in the reverse of the file's order */
	if (*previous != NULL) {
		opts.flags = BPF_F_AFTER;
		opts.relative_fd = bpf_program__fd(*previous);
	}
	else {
		opts.flags = place->flags;
		opts.relative_id = place->relative;
	}
	if ((link = bpf_program__attach_tcx(program, ifindex, &opts)) != NULL)
		*previous = program;
	return link;
}
#endif

static struct bpf_link *lualoader_attachprogram(const struct bpf_program *program, int ifindex,
	lualoader_place_t *place)
{
#if LUALOADER_HASTCX
	if (lualoader_istcx(program))
		return lualoader_attachtcx(program, ifindex, place);
#endif
	return bpf_program__attach_xdp(program, ifindex);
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
	/* below 1.3.0 libbpf reads no program type from the section, and the load fails with EINVAL */
	bpf_object__for_each_program(program, loader->object)
		if (!LUALOADER_HASTCX && lualoader_istcx(program))
			return lualoader_fail(L, "tcx needs libbpf 1.3.0");
	return 1;
}

static int lualoader_gc(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);

	bpf_object__close(loader->object);
	return 0;
}

/* the path the root pins a map at, pushed, or NULL for an internal map other than the lines */
static const char *lualoader_pinpath(lua_State *L, lualoader_t *loader, struct bpf_map *map, const char *root)
{
	if (map == bpf_object__find_map_by_name(loader->object, LUALOADER_PLACES))
		return lua_pushfstring(L, LUALOADER_LINES, root);
	/* .data, which no script opens, and whose dotted name bpffs refuses */
	if (bpf_map__is_internal(map))
		return NULL;
	return lua_pushfstring(L, "%s/%s", root, bpf_map__name(map));
}

/* with a buffer and no log level, libbpf retries a failed load verbosely into the buffer */
static const char *lualoader_loadobject(lualoader_t *loader)
{
	if (bpf_object__load(loader->object) == 0)
		return NULL;
	return loader->log[0] != '\0' ? loader->log : lualoader_strerror(errno);
}

static int lualoader_load(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	struct bpf_map *map;
	const char *err;

	/* the emitter writes no pinning attribute, so pin_root_path would reach no map */
	bpf_object__for_each_map(map, loader->object) {
		const char *path = lualoader_pinpath(L, loader, map, root);

		if (path == NULL)
			continue;
		if (bpf_map__set_pin_path(map, path) != 0)
			return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(errno));
		lua_pop(L, 1);
	}
	if ((err = lualoader_loadobject(loader)) != NULL)
		return lualoader_fail(L, "%s", err);
	lua_pushboolean(L, 1);
	return 1;
}

static void lualoader_checkplace(lua_State *L, int ix, lualoader_place_t *place)
{
	if (lua_isnoneornil(L, ix))
		return;
	place->flags = lualoader_flags[luaL_checkoption(L, ix, NULL, lualoader_wheres)];
	if ((place->relative = (__u32)luaL_optinteger(L, ix + 1, 0)) != 0)
		place->flags |= BPF_F_LINK;
}

/***
* Attaches every program to the device and pins each link under the root. The first TC program takes
* the place `where` names on its hook's chain, and each one after goes right after the one before it.
* @function attach
* @tparam string root the script's root
* @tparam string device the device's name
* @tparam[opt] string where `"before"` or `"after"`; without it, every program attaches last
* @tparam[opt] integer relative the id of the link `where` names; without it, first or last
* @treturn boolean true, or nil and a message, `an XDP program takes no place` among them
*/
static int lualoader_attach(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	const char *device = luaL_checkstring(L, 3);
	unsigned int ifindex = if_nametoindex(device);
	lualoader_place_t place = {0};
	struct bpf_program *program;

	lualoader_checkplace(L, 4, &place);
	if (ifindex == 0)
		return lualoader_fail(L, "couldn't find device %s", device);
	bpf_object__for_each_program(program, loader->object) {
		const char *name = bpf_program__name(program);
		const char *path = lua_pushfstring(L, LUALOADER_LINK, root, name);
		struct bpf_link *link;
		int err;

		if (place.flags != 0 && !lualoader_istcx(program))
			return lualoader_fail(L, "couldn't attach %s: an XDP program takes no place", name);
		if ((link = lualoader_attachprogram(program, (int)ifindex, &place)) == NULL)
			return lualoader_fail(L, "couldn't attach %s: %s", name, lualoader_strerror(errno));
		err = bpf_link__pin(link, path);
		bpf_link__destroy(link); /* closes the link: its pin holds it, or the close detaches it */
		if (err != 0)
			return lualoader_fail(L, "couldn't pin %s: %s", path, lualoader_strerror(err));
		lua_pop(L, 1);
	}
	lua_pushboolean(L, 1);
	return 1;
}

/* the release an unlinked pin leaves detaches from a work item (bpf_link_put), this in the call */
static int lualoader_detach(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	struct bpf_link *link = bpf_link__open(path);
	int err;

	if (link == NULL)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	err = bpf_link__detach(link);
	bpf_link__destroy(link);
	if (err != 0)
		return lualoader_fail(L, "couldn't detach %s: %s", path, lualoader_strerror(err));
	lua_pushboolean(L, 1);
	return 1;
}

/***
* Reads the id of a pinned link, which `attach` takes as its `relative`.
* @function linkid
* @tparam string path the link's pin
* @treturn integer the id, or nil and a message
*/
static int lualoader_linkid(lua_State *L)
{
	const char *path = luaL_checkstring(L, 1);
	struct bpf_link_info info;
	__u32 size = sizeof(info);
	int link = bpf_obj_get(path), err;

	if (link < 0)
		return lualoader_fail(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
	memset(&info, 0, sizeof(info));
	err = bpf_obj_get_info_by_fd(link, &info, &size);
	close(link);
	if (err != 0)
		return lualoader_fail(L, "couldn't read %s: %s", path, lualoader_strerror(err));
	lua_pushinteger(L, info.id);
	return 1;
}

#if LUALOADER_HASTCX
static const char *const lualoader_hooks[] = {"ingress", "egress", NULL};

static void lualoader_pushchain(lua_State *L, const __u32 *programs, const __u32 *links, __u32 count)
{
	__u32 i;

	lua_createtable(L, (int)count, 0);
	for (i = 0; i < count; i++) {
		lua_createtable(L, 0, 2);
		lua_pushinteger(L, programs[i]);
		lua_setfield(L, -2, "program");
		/* bpf_mprog_query @ kernel/bpf/mprog.c writes 0 for a program attached with no link */
		if (links[i] != 0) {
			lua_pushinteger(L, links[i]);
			lua_setfield(L, -2, "link");
		}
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
	const char *hook = lualoader_hooks[luaL_checkoption(L, 2, NULL, lualoader_hooks)];
	unsigned int ifindex = if_nametoindex(device);
	__u32 programs[LUALOADER_CHAIN], links[LUALOADER_CHAIN];
	LIBBPF_OPTS(bpf_prog_query_opts, query, .prog_ids = programs, .link_ids = links,
		.count = LUALOADER_CHAIN);
	enum bpf_prog_type type;
	enum bpf_attach_type attach;
	int err;

	if (ifindex == 0)
		return lualoader_fail(L, "couldn't find device %s", device);
	/* libbpf names the hook's attach type, which a uapi header older than the libbpf lacks */
	libbpf_prog_type_by_name(lua_pushfstring(L, LUALOADER_TCX "%s", hook), &type, &attach);
	if ((err = bpf_prog_query_opts((int)ifindex, attach, &query)) != 0)
		return lualoader_fail(L, "couldn't read %s's tcx %s: %s", device, hook,
			lualoader_strerror(err));
	lualoader_pushchain(L, programs, links, query.count);
	return 1;
}
#endif

static inline int lualoader_islink(const char *name)
{
	size_t length = strlen(name), suffix = strlen(LUALOADER_LINKSUFFIX);

	return length > suffix && strcmp(name + length - suffix, LUALOADER_LINKSUFFIX) == 0;
}

/* the paths of the links pinned under the root, in a table on the top of the stack, and their count */
static int lualoader_scan(lua_State *L, const char *root)
{
	DIR *dir = opendir(root);
	struct dirent *entry;
	int n = 0;

	if (dir == NULL)
		return -1;
	lua_newtable(L);
	/* a directory under a root is another script's root */
	while ((entry = readdir(dir)) != NULL)
		if (entry->d_type != DT_DIR && lualoader_islink(entry->d_name)) {
			lua_pushfstring(L, "%s/%s", root, entry->d_name);
			lua_rawseti(L, -2, ++n);
		}
	closedir(dir);
	return n;
}

/* tcx_link_update @ kernel/bpf/tcx.c compares no attach type, and either kind of link refuses a program of
 * another type only once the links before it took their new programs */
static int lualoader_athook(const struct bpf_program *program, const lualoader_linkinfo_t *info)
{
	if (lualoader_istcx(program))
		return info->type == LUALOADER_LINKTCX &&
			info->tcx.attach_type == bpf_program__expected_attach_type(program);
	return info->type == BPF_LINK_TYPE_XDP;
}

/* the program of the object that the pin of the link names, the old program the link runs, and its hook */
static const char *lualoader_match(lua_State *L, lualoader_t *loader, lualoader_link_t *link)
{
	const char *pin = strrchr(link->path, '/') + 1;
	const char *name = lua_pushlstring(L, pin, strcspn(pin, "-")); /* a program's name is a C identifier */
	lualoader_linkinfo_t info;
	__u32 size = sizeof(info);

	link->program = bpf_object__find_program_by_name(loader->object, name);
	if (link->program == NULL)
		return lua_pushfstring(L, "the object has no %s", name);
	memset(&info, 0, sizeof(info));
	if ((link->fd = bpf_obj_get(link->path)) < 0 || bpf_obj_get_info_by_fd(link->fd, &info, &size) != 0 ||
	    (link->old = bpf_prog_get_fd_by_id(info.prog_id)) < 0)
		return lua_pushfstring(L, "couldn't open %s: %s", link->path, lualoader_strerror(errno));
	if (!lualoader_athook(link->program, &info))
		return lua_pushfstring(L, "the link of %s is at another hook", name);
	lua_pop(L, 1);
	return NULL;
}

static int lualoader_haslink(const lualoader_link_t *links, int n, const struct bpf_program *program)
{
	int i;

	for (i = 0; i < n; i++)
		if (links[i].program == program)
			return 1;
	return 0;
}

/* adding or removing a program takes a stop and a run */
static const char *lualoader_check(lua_State *L, lualoader_t *loader, lualoader_link_t *links, int n)
{
	struct bpf_program *program;
	const char *err;
	int i;

	for (i = 0; i < n; i++)
		if ((err = lualoader_match(L, loader, &links[i])) != NULL)
			return err;
	bpf_object__for_each_program(program, loader->object)
		if (!lualoader_haslink(links, n, program))
			return lua_pushfstring(L, "%s has no link", bpf_program__name(program));
	return NULL;
}

/* based on map_is_reuse_compat() @ tools/lib/bpf/libbpf.c, which the load checks again */
static int lualoader_iscompat(const struct bpf_map *map, int fd)
{
	struct bpf_map_info info;
	__u32 size = sizeof(info);

	memset(&info, 0, sizeof(info));
	return bpf_obj_get_info_by_fd(fd, &info, &size) == 0 && info.type == bpf_map__type(map) &&
		info.key_size == bpf_map__key_size(map) && info.value_size == bpf_map__value_size(map) &&
		info.max_entries == bpf_map__max_entries(map) && info.map_flags == bpf_map__map_flags(map);
}

/* a running kernel script holds the maps it opened, so a declared map the root pins is kept, and one
 * that does not match refuses the replacement */
static const char *lualoader_keep(lua_State *L, lualoader_t *loader, const char *root)
{
	struct bpf_map *map;

	bpf_object__for_each_map(map, loader->object) {
		const char *path;
		int fd, compat;

		/* the errors pair counts the old object's places, and is pinned once the links run the new one */
		if (bpf_map__is_internal(map) || strcmp(bpf_map__name(map), LUALOADER_ERRORS) == 0)
			continue;
		path = lualoader_pinpath(L, loader, map, root);
		if ((fd = bpf_obj_get(path)) < 0 && errno == ENOENT) {
			lua_pop(L, 1);
			continue;
		}
		if (fd < 0)
			return lua_pushfstring(L, "couldn't open %s: %s", path, lualoader_strerror(errno));
		compat = lualoader_iscompat(map, fd);
		close(fd);
		if (!compat)
			return lua_pushfstring(L, "map %s does not match the running one", bpf_map__name(map));
		if (bpf_map__set_pin_path(map, path) != 0)
			return lua_pushfstring(L, "couldn't pin %s: %s", path, lualoader_strerror(errno));
		lua_pop(L, 1);
	}
	return NULL;
}

/* the links updated before one the kernel refuses, as one whose device went away, run their old programs
 * again, and the message names any whose old program the kernel refuses too */
static const char *lualoader_update(lua_State *L, lualoader_link_t *links, int n)
{
	int i, err;

	for (i = 0; i < n; i++)
		if ((err = bpf_link_update(links[i].fd, bpf_program__fd(links[i].program), NULL)) != 0) {
			const char *message = lua_pushfstring(L, "couldn't update %s: %s", links[i].path,
				lualoader_strerror(err));

			while (i-- > 0)
				if ((err = bpf_link_update(links[i].fd, links[i].old, NULL)) != 0) {
					message = lua_pushfstring(L, "%s, and %s keeps the new program: %s", message,
						links[i].path, lualoader_strerror(err));
					lua_replace(L, -2);
				}
			return message;
		}
	return NULL;
}

static int lualoader_iskept(lualoader_t *loader, const char *path)
{
	struct bpf_map *map;

	bpf_object__for_each_map(map, loader->object)
		if (bpf_map__pin_path(map) != NULL && strcmp(bpf_map__pin_path(map), path) == 0)
			return 1;
	return 0;
}

/* the root unpins what no kept map is, the old errors pair among it, and pins the rest of the object's maps */
static const char *lualoader_repin(lua_State *L, lualoader_t *loader, const char *root)
{
	DIR *dir = opendir(root);
	struct dirent *entry;
	struct bpf_map *map;
	const char *path;

	if (dir == NULL)
		return lua_pushfstring(L, "couldn't open %s: %s", root, lualoader_strerror(errno));
	while ((entry = readdir(dir)) != NULL) {
		if (entry->d_type == DT_DIR || lualoader_islink(entry->d_name))
			continue;
		path = lua_pushfstring(L, "%s/%s", root, entry->d_name);
		if (!lualoader_iskept(loader, path) && unlink(path) != 0) {
			closedir(dir);
			return lua_pushfstring(L, "couldn't unpin %s: %s", path, lualoader_strerror(errno));
		}
		lua_pop(L, 1);
	}
	closedir(dir);
	bpf_object__for_each_map(map, loader->object) {
		int err;

		if ((path = lualoader_pinpath(L, loader, map, root)) == NULL)
			continue;
		if (!bpf_map__is_pinned(map) && (err = bpf_map__pin(map, path)) != 0)
			return lua_pushfstring(L, "couldn't pin %s: %s", path, lualoader_strerror(err));
		lua_pop(L, 1);
	}
	return NULL;
}

/* the links of the paths lualoader_scan left on the top of the stack, none of them open yet */
static lualoader_link_t *lualoader_newlinks(lua_State *L, int n)
{
	lualoader_link_t *links = lua_newuserdatauv(L, n * sizeof(lualoader_link_t), 0);
	int i;

	for (i = 0; i < n; i++) {
		lua_rawgeti(L, -2, i + 1);
		links[i].path = lua_tostring(L, -1); /* the table keeps it */
		lua_pop(L, 1);
		links[i].fd = links[i].old = -1;
		links[i].program = NULL;
	}
	return links;
}

/* the link and its old program, which lualoader_match opened */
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

/* every check that can refuse, the verifier's included, runs before the first link is updated */
static const char *lualoader_swap(lua_State *L, lualoader_t *loader, const char *root, lualoader_link_t *links, int n)
{
	const char *err;

	if ((err = lualoader_check(L, loader, links, n)) != NULL || (err = lualoader_keep(L, loader, root)) != NULL ||
	    (err = lualoader_loadobject(loader)) != NULL)
		return err;
	return lualoader_update(L, links, n);
}

/***
* Replaces the program of each link pinned under the root, in place, with the program of this object
* its pin names, keeping each map the root pins that matches the one the object declares.
* @function replace
* @tparam string root the running script's root
* @treturn boolean true, or nil and the reason the replacement was refused
* @treturn[opt] string where the links run the new object, the reason the root could not pin or unpin
*   its maps
*/
static int lualoader_replace(lua_State *L)
{
	lualoader_t *loader = luaL_checkudata(L, 1, LUALOADER_OBJECT);
	const char *root = luaL_checkstring(L, 2);
	int n = lualoader_scan(L, root);
	lualoader_link_t *links;
	const char *err;

	if (n < 0)
		return lualoader_fail(L, "couldn't open %s: %s", root, lualoader_strerror(errno));
	links = lualoader_newlinks(L, n);
	err = lualoader_swap(L, loader, root, links, n);
	lualoader_closelinks(links, n);
	if (err != NULL)
		return lualoader_fail(L, "%s", err);
	err = lualoader_repin(L, loader, root);
	lua_pushboolean(L, 1);
	if (err == NULL)
		return 1;
	lua_pushstring(L, err);
	return 2;
}

static inline int lualoader_ispercpu(__u32 type)
{
	return type == BPF_MAP_TYPE_PERCPU_ARRAY || type == BPF_MAP_TYPE_PERCPU_HASH ||
		type == BPF_MAP_TYPE_LRU_PERCPU_HASH || type == BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE;
}

/* nil, the message and the error number, as io.open answers, which tells a path that pins nothing */
static int lualoader_failerrno(lua_State *L, const char *format, const char *path, int err)
{
	lualoader_fail(L, format, path, lualoader_strerror(err));
	lua_pushinteger(L, err);
	return 3;
}

/* the bytes of the entry at the index of the map, or a sequence of each possible CPU's */
static int lualoader_entry(lua_State *L, int map, const char *path, __u32 index)
{
	struct bpf_map_info info;
	__u32 size = sizeof(info);
	int ncpus = 1, percpu, cpu;
	size_t stride;
	char *value;

	memset(&info, 0, sizeof(info));
	if (bpf_obj_get_info_by_fd(map, &info, &size) != 0)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	percpu = lualoader_ispercpu(info.type);
	if (percpu && (ncpus = libbpf_num_possible_cpus()) < 0)
		return lualoader_failerrno(L, "couldn't count the CPUs of %s: %s", path, -ncpus);
	/* round_up(value_size, 8), as bpf_map_value_size @ kernel/bpf/syscall.c spaces the CPUs' values */
	stride = percpu ? (info.value_size + 7) & ~7U : info.value_size;
	value = lua_newuserdatauv(L, stride * ncpus, 0);
	if (bpf_map_lookup_elem(map, &index, value) != 0)
		return lualoader_failerrno(L, "couldn't read %s: %s", path, errno);
	if (!percpu) {
		lua_pushlstring(L, value, info.value_size);
		return 1;
	}
	lua_createtable(L, ncpus, 0);
	for (cpu = 0; cpu < ncpus; cpu++) {
		lua_pushlstring(L, value + stride * cpu, info.value_size);
		lua_rawseti(L, -2, cpu + 1);
	}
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

static const luaL_Reg lualoader_mt[] = {
	{"load", lualoader_load},
	{"attach", lualoader_attach},
	{"replace", lualoader_replace},
	{"__gc", lualoader_gc},
	{NULL, NULL}
};

static const luaL_Reg lualoader_lib[] = {
	{"open", lualoader_open},
	{"detach", lualoader_detach},
	{"lookup", lualoader_lookup},
	{"linkid", lualoader_linkid},
#if LUALOADER_HASTCX
	{"chain", lualoader_chain},
#endif
	{NULL, NULL}
};

int luaopen_luaebpf_loader(lua_State *L)
{
	luaL_newmetatable(L, LUALOADER_OBJECT);
	luaL_setfuncs(L, lualoader_mt, 0);
	lua_pushvalue(L, -1);
	lua_setfield(L, -2, "__index");
	lua_pop(L, 1);
	luaL_newlib(L, lualoader_lib);
	return 1;
}

