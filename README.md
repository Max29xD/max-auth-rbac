<p align="center">
  <img src="https://raw.githubusercontent.com/Max29xD/max-auth-rbac/main/assets/readme/hero.svg" width="100%" alt="max-auth-rbac: RBAC dinámico para Better Auth. Los roles cashier y kardex se combinan en permisos efectivos, con exclusiones por rol." />
</p>

<p align="center">
  <strong>RBAC clásico y dinámico para Better Auth.</strong> Los roles son paquetes de permisos reutilizables, un usuario puede tener varios roles y los permisos <code>resource:action</code> de cada rol se editan en runtime desde un dashboard — sin redeploy.
</p>

<p align="center">
  <a href="https://github.com/Max29xD/max-auth-rbac/stargazers"><img src="https://shieldcn.dev/github/stars/Max29xD/max-auth-rbac.svg?variant=secondary&size=sm" alt="Estrellas en GitHub" /></a>
  <a href="https://github.com/Max29xD/max-auth-rbac/blob/main/LICENSE"><img src="https://shieldcn.dev/github/license/Max29xD/max-auth-rbac.svg?variant=secondary&size=sm" alt="Licencia MIT" /></a>
  <img src="https://shieldcn.dev/badge/max-auth-rbac-0.1.1-8b5cf6.svg?variant=secondary&size=sm" alt="Versión 0.1.1" />
  <img src="https://shieldcn.dev/badge/Integration_Tests-15_passing-22c55e.svg?variant=secondary&size=sm" alt="15 tests de integración pasando" />
  <img src="https://shieldcn.dev/badge/Better_Auth-1.7-18181b.svg?logo=betterauth&variant=secondary&size=sm" alt="Better Auth 1.7" />
  <img src="https://shieldcn.dev/badge/TypeScript-typed-3178c6.svg?logo=typescript&variant=secondary&size=sm" alt="TypeScript tipado" />
</p>

Single-tenant por diseño: sin organizaciones, sin SaaS, sin servidor externo. Better Auth se encarga de la autenticación; este plugin se encarga de la autorización en tu propia base de datos.

## Pruebas

15 tests de integración corren contra SQLite en memoria y cubren estos comportamientos:

| Dimensión                  | Qué verifican los tests                                                                                                                          |
| :------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------- |
| **Rol por defecto**        | El rol `cashier` por defecto solo tiene `sale:create`                                                                                            |
| **Roles custom**           | Un admin crea un rol a medida con permisos granulares                                                                                            |
| **Validación de catálogo** | Los permisos fuera del catálogo inyectado se rechazan                                                                                            |
| **Unión multi-rol**        | Un usuario suma dos roles y se aplica la unión de permisos                                                                                       |
| **Permisos denegados**     | Sin `roles:create` un usuario no puede crear roles                                                                                               |
| **Anti-escalada**          | Un usuario no puede otorgar permisos, ni asignar roles, más allá de los suyos                                                                    |
| **Anti-bloqueo**           | Al último portador de `roles:assignMembers` / `roles:managePermissions` no se le puede quitar; los roles de sistema y en uso no se pueden borrar |
| **Exclusiones de rol**     | Las excepciones restringen solo dentro de un rol y se restauran al quitarlas                                                                     |

## Instalación y primer uso

```bash
bun add max-auth-rbac better-auth
```

```ts
// auth.ts (servidor)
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

El **catálogo lo inyecta cada app consumidora** — este paquete no conoce recursos concretos. Todo permiso escrito por la API se valida contra el catálogo.

## Cómo funciona

- **Los roles son clasificaciones, no organizaciones.** Un rol es un paquete reutilizable de permisos con cualquier número de miembros.
- **Las membresías son muchos a muchos.** Un usuario puede ser `cashier` _y_ tener un segundo rol custom; los permisos efectivos son la unión de todos los roles asignados.
- **Los permisos son switches.** Cada fila `resource:action` de un rol se puede activar o desactivar en runtime; los cambios aplican al instante, sin redeploy.
- **Excepciones por usuario y rol.** `setRoleExclusions` quita permisos heredados para un usuario en un rol concreto — otro rol puede seguir otorgándolos. Al quitar la membresía se borran sus excepciones.

<p align="center">
  <img src="https://raw.githubusercontent.com/Max29xD/max-auth-rbac/main/assets/readme/flow.svg" width="100%" alt="Un usuario tiene los roles cashier y kardex; su unión es sale:create y kardex:view. Las exclusiones de rol quitan un par. La petición se permite solo si el permiso está en el catálogo y otorgado." />
</p>

## Schema y seeding

Genera los cuatro modelos del plugin con tu flujo de ORM (p. ej. el CLI de Better Auth con Drizzle) y corre la migración:

| Modelo           | Campos                                                           |
| ---------------- | ---------------------------------------------------------------- |
| `role`           | `name` (único), `label`, `isSystem`                              |
| `rolePermission` | `roleId` → `role.id`, `resource`, `action`                       |
| `userRole`       | `userId` → `user.id`, `roleId` → `role.id`                       |
| `roleExclusion`  | `userId` → `user.id`, `roleId` → `role.id`, `resource`, `action` |

**El seeding es obligatorio.** Los endpoints de gestión están protegidos por permisos `roles:*`, así que alguien debe tenerlos primero. En tu seed/migración:

1. Inserta el rol de sistema admin (`isSystem: true`) con **todos** los permisos de tu catálogo, incluidos `roles:assignMembers` y `roles:managePermissions`.
2. Asígnalo al primer administrador con una fila `userRole`.

Las guardas impiden borrar roles de sistema, borrar roles con miembros y quitarle `roles:assignMembers` al último portador.

## Endpoints y permisos requeridos

Todos bajo `/rbac` y todos los chequeos se validan en el servidor:

| Endpoint                        | Método | Requiere                             |
| ------------------------------- | ------ | ------------------------------------ |
| `/rbac/list-roles`              | GET    | `roles:view`                         |
| `/rbac/create-role`             | POST   | `roles:create`                       |
| `/rbac/update-role-permissions` | POST   | `roles:managePermissions`            |
| `/rbac/delete-role`             | POST   | `roles:delete`                       |
| `/rbac/set-user-roles`          | POST   | `roles:assignMembers`                |
| `/rbac/list-role-members`       | GET    | `roles:view`                         |
| `/rbac/set-role-exclusions`     | POST   | `roles:assignMembers`                |
| `/rbac/list-role-exclusions`    | GET    | sesión propia / `roles:view` (otros) |
| `/rbac/my-permissions`          | GET    | sesión iniciada                      |
| `/rbac/has-permission`          | POST   | sesión propia / `roles:view` (otros) |

## Autor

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
  <sub>RBAC clásico para Better Auth · <a href="./LICENSE">Licencia MIT</a></sub>
</p>
