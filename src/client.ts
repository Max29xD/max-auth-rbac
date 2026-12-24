import type { BetterAuthClientPlugin } from "better-auth/client";
import type { rbac } from "./plugin.js";

export const rbacClient = () =>
	({
		id: "rbac",
		$InferServerPlugin: {} as ReturnType<typeof rbac>,
		pathMethods: {
			"/rbac/list-roles": "GET",
			"/rbac/create-role": "POST",
			"/rbac/update-role-permissions": "POST",
			"/rbac/delete-role": "POST",
			"/rbac/set-user-roles": "POST",
			"/rbac/list-role-members": "GET",
			"/rbac/set-role-exclusions": "POST",
			"/rbac/list-role-exclusions": "GET",
			"/rbac/my-permissions": "GET",
			"/rbac/has-permission": "POST",
		},
	}) satisfies BetterAuthClientPlugin;
