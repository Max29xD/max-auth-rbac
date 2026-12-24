<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://shieldcn.dev/header/glow.svg?title=max-auth-rbac&subtitle=Classic+dynamic+RBAC+for+Better+Auth+%C2%B7+Permissions+at+runtime+%C2%B7+Single-tenant&logo=betterauth&mode=dark&theme=violet" />
    <img alt="max-auth-rbac Banner" src="https://shieldcn.dev/header/glow.svg?title=max-auth-rbac&subtitle=Classic+dynamic+RBAC+for+Better+Auth+%C2%B7+Permissions+at+runtime+%C2%B7+Single-tenant&logo=betterauth&mode=light&theme=violet" />
  </picture>
</p>

<p align="center">
  <strong>Classic, dynamic RBAC for Better Auth: roles are classifications many users can share, one user can hold several roles, and each role's atomic <code>resource:action</code> permissions are edited at runtime from a dashboard — no redeploy.</strong>
</p>

<p align="center">
  <a href="https://github.com/Max29xD/max-auth-rbac/stargazers"><img src="https://shieldcn.dev/github/stars/Max29xD/max-auth-rbac.svg?variant=secondary&size=sm" alt="GitHub stars" /></a>
  <a href="https://github.com/Max29xD/max-auth-rbac/blob/main/LICENSE"><img src="https://shieldcn.dev/github/license/Max29xD/max-auth-rbac.svg?variant=secondary&size=sm" alt="License" /></a>
  <a href="https://github.com/Max29xD/max-auth-rbac/graphs/contributors"><img src="https://shieldcn.dev/github/contributors/Max29xD/max-auth-rbac.svg?variant=secondary&size=sm" alt="Contributors" /></a>
  <a href="https://github.com/Max29xD/max-auth-rbac/commits"><img src="https://shieldcn.dev/github/last-commit/Max29xD/max-auth-rbac.svg?variant=secondary&size=sm" alt="Last commit" /></a>
</p>

<p align="center">
  <a href="https://better-auth.com"><img src="https://shieldcn.dev/badge/Better_Auth-1.7-18181b.svg?logo=betterauth&variant=secondary&size=sm" alt="Better Auth 1.7" /></a>
  <a href="https://www.typescriptlang.org"><img src="https://shieldcn.dev/badge/TypeScript-typed-3178c6.svg?logo=typescript&variant=secondary&size=sm" alt="TypeScript" /></a>
  <a href="https://zod.dev"><img src="https://shieldcn.dev/badge/Zod-4-3068b7.svg?logo=zod&variant=secondary&size=sm" alt="Zod 4" /></a>
  <a href="https://biomejs.dev"><img src="https://shieldcn.dev/badge/Biome-check-60a5fa.svg?logo=biome&variant=secondary&size=sm" alt="Biome" /></a>
  <a href="https://bun.sh"><img src="https://shieldcn.dev/badge/Bun-runtime-fbf0df.svg?logo=bun&variant=secondary&size=sm" alt="Bun" /></a>
</p>

<p align="center">
  <img src="https://shieldcn.dev/badge/Integration_Tests-15_passing-22c55e.svg?variant=secondary&size=sm" alt="15 integration tests passing" />
  <img src="https://shieldcn.dev/badge/Single-tenant-No_external_server-8b5cf6.svg?variant=secondary&size=sm" alt="Single-tenant, no external server" />
  <img src="https://shieldcn.dev/badge/Runtime_Permissions-No_redeploy-a855f7.svg?variant=secondary&size=sm" alt="Runtime permissions, no redeploy" />
</p>

<p align="center">
  <a href="#-overview">Overview</a> •
  <a href="#-install--first-use">Install &amp; first use</a> •
  <a href="#-how-it-works">How it works</a> •
  <a href="#-schema--seeding">Schema &amp; seeding</a> •
  <a href="#-endpoints--required-permissions">Endpoints</a> •
  <a href="#-commands">Commands</a> •
  <a href="#-author">Author</a>
</p>

---

## 🧭 Overview

Single-tenant by design: no organizations, no SaaS, no external server. Better Auth handles authentication; this plugin handles authorization in your own database.

**Proof:** 15 integration tests against an in-memory SQLite database cover the behaviors below:

| Dimension               | Coverage                                                                                                                       |
| :---------------------- | :----------------------------------------------------------------------------------------------------------------------------- |
| **Default role**        | The default `cashier` role only holds `sale:create`                                                                            |
| **Custom roles**        | An admin creates a custom role with granular permissions                                                                       |
| **Catalog validation**  | Permissions outside the injected catalog are rejected                                                                          |
| **Multi-role union**    | A user sums two roles and the union of permissions applies                                                                     |
| **Denied permissions**  | Without `roles:create` a user cannot create roles                                                                              |
| **Anti-escalation**     | A user cannot grant permissions (or assign roles) beyond their own                                                             |
| **Anti-lockout guards** | The last `roles:assignMembers` / `roles:managePermissions` holder cannot be removed; system and in-use roles cannot be deleted |
| **Role exclusions**     | Exceptions restrict only within one role and are restored on removal                                                           |

---

## 🚀 Install & first use

```bash
bun add max-auth-rbac
bun add better-auth # peer dependency, provided by your app
```

```ts
// auth.ts (server)
import { betterAuth } from "better-auth";
import { rbac } from "max-auth-rbac";

export const auth = betterAuth({
	plugins: [
		rbac({
			catalog: {
				roles: [
					"view",
					"create",
					"delete",
					"managePermissions",
					"assignMembers",
				],
				sale: ["create", "refund"],
				kardex: ["view", "move"],
			},
			defaultRoleId: "role-cashier",
		}),
	],
});
```

```ts
// auth-client.ts
import { createAuthClient } from "better-auth/react";
import { rbacClient } from "max-auth-rbac/client";

export const authClient = createAuthClient({ plugins: [rbacClient()] });

await authClient.rbac.createRole({ name: "solo-kardex", label: "Solo kárdex" });
await authClient.rbac.updateRolePermissions({
	roleId: "role-solo-kardex",
	permissions: [{ resource: "kardex", action: "view" }],
});
await authClient.rbac.setUserRoles({
	userId,
	roleIds: ["role-cashier", "role-solo-kardex"],
});
```

The **catalog is injected by each consuming app** — this package knows no concrete resources. Every permission written through the API is validated against it.

---

## ⚙️ How it works

- **Roles are classifications, not organizations.** A role is a reusable bundle of permissions with any number of members.
- **Memberships are many-to-many.** A user can be `cashier` _and_ hold a second custom role; effective permissions are the union of all assigned roles.
- **Permissions are switches.** Each `resource:action` row in a role can be flipped at runtime; changes apply immediately, no redeploy.
- **Exceptions per user and role.** `setRoleExclusions` removes inherited permissions for one user in one role only — another role can still grant them. Removing the membership deletes its exceptions.

```mermaid
flowchart TD
    USER["User"] --> MEMBERSHIP["userRole memberships"]
    MEMBERSHIP --> ROLES["Roles (many-to-many)"]
    ROLES --> UNION["Effective permissions = union of all roles"]
    EXCL["roleExclusion (per user + role)"] -.->|removes| UNION
    UNION --> CATALOG{"resource:action in catalog?"}
    CATALOG -->|yes| CHECK{"granted?"}
    CATALOG -->|no| DENY["Denied"]
    CHECK -->|yes| ALLOW["Action allowed"]
    CHECK -->|no| DENY
```

---

## 🗄️ Schema & seeding

Generate the plugin's three models with your ORM flow (e.g. the Better Auth CLI with Drizzle) and run the migration:

| Model            | Fields                                                           |
| ---------------- | ---------------------------------------------------------------- |
| `role`           | `name` (unique), `label`, `isSystem`                             |
| `rolePermission` | `roleId` → `role.id`, `resource`, `action`                       |
| `userRole`       | `userId` → `user.id`, `roleId` → `role.id`                       |
| `roleExclusion`  | `userId` → `user.id`, `roleId` → `role.id`, `resource`, `action` |

**Seeding is required.** The management endpoints are guarded by `roles:*` permissions, so somebody must hold them first. In your seed/migration:

1. Insert the system admin role (`isSystem: true`) with **every** permission in your catalog, including `roles:assignMembers` and `roles:managePermissions`.
2. Assign it to the first administrator with a `userRole` row.

Guards prevent deleting system roles, deleting roles with members, and removing the last `roles:assignMembers` holder.

---

## 🔌 Endpoints & required permissions

All under `/rbac`, all checks enforced server-side:

| Endpoint                        | Method | Requires                                 |
| ------------------------------- | ------ | ---------------------------------------- |
| `/rbac/list-roles`              | GET    | `roles:view`                             |
| `/rbac/create-role`             | POST   | `roles:create`                           |
| `/rbac/update-role-permissions` | POST   | `roles:managePermissions`                |
| `/rbac/delete-role`             | POST   | `roles:delete`                           |
| `/rbac/set-user-roles`          | POST   | `roles:assignMembers`                    |
| `/rbac/list-role-members`       | GET    | `roles:view`                             |
| `/rbac/set-role-exclusions`     | POST   | `roles:assignMembers`                    |
| `/rbac/list-role-exclusions`    | GET    | signed in (self) / `roles:view` (others) |
| `/rbac/my-permissions`          | GET    | signed in                                |
| `/rbac/has-permission`          | POST   | signed in (self) / `roles:view` (others) |

---

## 🛠️ Commands

```text
max-auth-rbac/
├── src/plugin.ts        # Server plugin: schema, endpoints, guards
├── src/client.ts        # rbacClient() typed client for Better Auth
└── tests/rbac.test.ts   # 15 integration tests (in-memory SQLite)
```

| Comando             | Propósito                                |
| :------------------ | :--------------------------------------- |
| `bun test`          | Run the 15 integration tests             |
| `bun run typecheck` | Static type check (`tsc --noEmit`)       |
| `bun run check`     | Biome check + TypeScript + Knip          |
| `bun run build`     | Build the plugin and client into `dist/` |

---

## 👨‍💻 Author

<p align="center">
  <b>Marcos Bonilla (MaxCoding)</b><br>
  <i>Fullstack &amp; Systems Architect · UI/UX Designer</i>
</p>

<p align="center">
  <a href="https://maxcoding.pages.dev/"><img src="https://shieldcn.dev/badge/Portfolio-maxcoding.pages.dev-10b981.svg?logo=cloudflarepages&variant=secondary" alt="Portfolio" /></a>
  <a href="https://github.com/Max29xD"><img src="https://shieldcn.dev/badge/GitHub-Max29xD-181717.svg?logo=github&variant=secondary" alt="GitHub" /></a>
  <a href="https://www.linkedin.com/in/maxcoding"><img src="https://shieldcn.dev/badge/LinkedIn-MaxCoding-0a66c2.svg?logo=linkedin&variant=secondary" alt="LinkedIn" /></a>
  <a href="mailto:marcos291198@gmail.com"><img src="https://shieldcn.dev/badge/Email-marcos291198@gmail.com-ea4335.svg?logo=gmail&variant=secondary" alt="Email" /></a>
</p>

<p align="center">
  <sub>Classic RBAC for Better Auth · <a href="./LICENSE">MIT License</a></sub>
</p>
