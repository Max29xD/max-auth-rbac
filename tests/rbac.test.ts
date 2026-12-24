import { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { betterAuth } from "better-auth";
import { createAuthClient } from "better-auth/client";
import { rbacClient } from "../src/client";
import { rbac } from "../src/plugin";

const catalog = {
	roles: ["view", "create", "delete", "managePermissions", "assignMembers"],
	sale: ["create", "refund"],
	kardex: ["view", "move"],
} as const;

const sqlite = new Database(":memory:");
sqlite.exec(`
	CREATE TABLE user (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
		emailVerified INTEGER NOT NULL DEFAULT 0, image TEXT,
		createdAt INTEGER NOT NULL, updatedAt INTEGER NOT NULL
	);
	CREATE TABLE session (
		id TEXT PRIMARY KEY, expiresAt INTEGER NOT NULL, token TEXT NOT NULL UNIQUE,
		createdAt INTEGER NOT NULL, updatedAt INTEGER NOT NULL,
		ipAddress TEXT, userAgent TEXT, userId TEXT NOT NULL
	);
	CREATE TABLE account (
		id TEXT PRIMARY KEY, accountId TEXT NOT NULL, providerId TEXT NOT NULL,
		userId TEXT NOT NULL, accessToken TEXT, refreshToken TEXT, idToken TEXT,
		accessTokenExpiresAt INTEGER, refreshTokenExpiresAt INTEGER, scope TEXT,
		password TEXT, createdAt INTEGER NOT NULL, updatedAt INTEGER NOT NULL
	);
	CREATE TABLE verification (
		id TEXT PRIMARY KEY, identifier TEXT NOT NULL, value TEXT NOT NULL,
		expiresAt INTEGER NOT NULL, createdAt INTEGER NOT NULL, updatedAt INTEGER NOT NULL
	);
	CREATE TABLE role (
		id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, label TEXT NOT NULL,
		isSystem INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE rolePermission (
		id TEXT PRIMARY KEY, roleId TEXT NOT NULL, resource TEXT NOT NULL, action TEXT NOT NULL
	);
	CREATE TABLE userRole (
		id TEXT PRIMARY KEY, userId TEXT NOT NULL, roleId TEXT NOT NULL
	);
	CREATE TABLE roleExclusion (
		id TEXT PRIMARY KEY, userId TEXT NOT NULL, roleId TEXT NOT NULL,
		resource TEXT NOT NULL, action TEXT NOT NULL
	);
`);

const insertRole = sqlite.prepare(
	"INSERT INTO role (id, name, label, isSystem) VALUES (?, ?, ?, ?)",
);
const insertPermission = sqlite.prepare(
	"INSERT INTO rolePermission (id, roleId, resource, action) VALUES (?, ?, ?, ?)",
);

function seedRole(
	id: string,
	name: string,
	label: string,
	isSystem: boolean,
	perms: string[],
) {
	insertRole.run(id, name, label, isSystem ? 1 : 0);
	for (const perm of perms) {
		const [resource, action] = perm.split(":") as [string, string];
		insertPermission.run(`${id}:${perm}`, id, resource, action);
	}
}

const allCatalogPermissions = Object.entries(catalog).flatMap(
	([resource, actions]) => actions.map((action) => `${resource}:${action}`),
);
seedRole("role-admin", "admin", "Administrator", true, allCatalogPermissions);
seedRole("role-cashier", "cashier", "Cashier", false, ["sale:create"]);
seedRole("role-manager", "manager", "Manager", false, [
	"roles:view",
	"roles:managePermissions",
]);

const auth = betterAuth({
	secret: "test-secret-that-is-long-enough-for-better-auth-validation",
	baseURL: "http://localhost:3000",
	database: sqlite,
	emailAndPassword: { enabled: true },
	rateLimit: { enabled: false },
	logger: { level: "error" },
	plugins: [rbac({ catalog, defaultRoleId: "role-cashier" })],
});

async function signUp(email: string) {
	const res = await auth.api.signUpEmail({
		body: {
			name: email.split("@")[0] ?? email,
			email,
			password: "password123",
		},
		asResponse: true,
	});
	const data = (await res.json()) as { user: { id: string } };
	const cookie = res.headers.get("set-cookie")?.split(";")[0];
	return { user: data.user, headers: new Headers({ cookie: cookie ?? "" }) };
}

async function expectThrows(fn: () => Promise<unknown>) {
	let threw = false;
	try {
		await fn();
	} catch {
		threw = true;
	}
	expect(threw).toBe(true);
}

const admin = await signUp("admin@test.local");
// Simula la siembra: el primer administrador recibe el rol sistema.
sqlite.run("UPDATE userRole SET roleId = 'role-admin' WHERE userId = ?", [
	admin.user.id,
]);
const cashier = await signUp("cashier@test.local");
const manager = await signUp("manager@test.local");
sqlite.run("UPDATE userRole SET roleId = 'role-manager' WHERE userId = ?", [
	manager.user.id,
]);

let soloKardexRoleId = "";
let limitedUserId = "";

describe("max-auth-rbac", () => {
	test("cashier por defecto solo tiene sale:create", async () => {
		const mine = await auth.api.myPermissions({ headers: cashier.headers });
		expect(mine.permissions).toEqual(["sale:create"]);
	});

	test("admin crea un rol custom y le asigna permisos granulares", async () => {
		const created = await auth.api.createRole({
			body: { name: "solo-kardex", label: "Solo kárdex" },
			headers: admin.headers,
		});
		soloKardexRoleId = created.role.id as string;

		const updated = await auth.api.updateRolePermissions({
			body: {
				roleId: soloKardexRoleId,
				permissions: [{ resource: "kardex", action: "view" }],
			},
			headers: admin.headers,
		});
		expect(updated.success).toBe(true);
	});

	test("rechaza permisos fuera del catálogo", async () => {
		await expectThrows(() =>
			auth.api.updateRolePermissions({
				body: {
					roleId: soloKardexRoleId,
					permissions: [{ resource: "sale", action: "delete" }],
				},
				headers: admin.headers,
			}),
		);
	});

	test("un usuario suma dos roles y la unión de permisos se aplica", async () => {
		await auth.api.setUserRoles({
			body: {
				userId: cashier.user.id,
				roleIds: ["role-cashier", soloKardexRoleId],
			},
			headers: admin.headers,
		});
		const mine = await auth.api.myPermissions({ headers: cashier.headers });
		expect(mine.permissions).toContain("sale:create");
		expect(mine.permissions).toContain("kardex:view");

		const canMove = await auth.api.hasPermission({
			body: { resource: "kardex", action: "move" },
			headers: cashier.headers,
		});
		expect(canMove.success).toBe(false);
	});

	test("sin permiso roles:create no puede crear roles", async () => {
		await expectThrows(() =>
			auth.api.createRole({
				body: { name: "nope", label: "Nope" },
				headers: cashier.headers,
			}),
		);
	});

	test("no se puede borrar un rol en uso ni uno de sistema", async () => {
		await expectThrows(() =>
			auth.api.deleteRole({
				body: { roleId: soloKardexRoleId },
				headers: admin.headers,
			}),
		);
		await expectThrows(() =>
			auth.api.deleteRole({
				body: { roleId: "role-admin" },
				headers: admin.headers,
			}),
		);
	});

	test("protección anti-bloqueo: el último assignMembers no se quita a sí mismo", async () => {
		await expectThrows(() =>
			auth.api.setUserRoles({
				body: { userId: admin.user.id, roleIds: [] },
				headers: admin.headers,
			}),
		);
	});

	test("liberado el rol, sí se puede borrar", async () => {
		await auth.api.setUserRoles({
			body: { userId: cashier.user.id, roleIds: ["role-cashier"] },
			headers: admin.headers,
		});
		const deleted = await auth.api.deleteRole({
			body: { roleId: soloKardexRoleId },
			headers: admin.headers,
		});
		expect(deleted.success).toBe(true);
	});

	test("no puede otorgar permisos que no tiene (anti-escalada)", async () => {
		await expectThrows(() =>
			auth.api.updateRolePermissions({
				body: {
					roleId: "role-cashier",
					permissions: [
						{ resource: "sale", action: "create" },
						{ resource: "sale", action: "refund" },
					],
				},
				headers: manager.headers,
			}),
		);
	});

	test("anti-bloqueo: no se puede dejar el sistema sin managePermissions", async () => {
		// El manager se quita a sí mismo managePermissions (admin sigue siendo holder).
		await auth.api.updateRolePermissions({
			body: {
				roleId: "role-manager",
				permissions: [{ resource: "roles", action: "view" }],
			},
			headers: manager.headers,
		});
		// Ahora el admin es el único holder: no puede quitarse managePermissions.
		const withoutManage = allCatalogPermissions
			.filter((p) => p !== "roles:managePermissions")
			.map((p) => {
				const [resource, action] = p.split(":") as [string, string];
				return { resource, action };
			});
		await expectThrows(() =>
			auth.api.updateRolePermissions({
				body: { roleId: "role-admin", permissions: withoutManage },
				headers: admin.headers,
			}),
		);
	});

	test("listRoleMembers devuelve solo campos públicos del usuario", async () => {
		const result = await auth.api.listRoleMembers({
			query: { roleId: "role-cashier" },
			headers: admin.headers,
		});
		expect(result.members).toHaveLength(1);
		expect(result.members[0]).not.toHaveProperty("createdAt");
		expect(result.members[0]?.email).toBe("cashier@test.local");
	});

	test("listRoles agrupa permisos y conteo de miembros", async () => {
		const roles = await auth.api.listRoles({ headers: admin.headers });
		const cashierRole = roles.find((r) => r.name === "cashier");
		expect(cashierRole?.permissions).toContainEqual({
			resource: "sale",
			action: "create",
		});
		expect(cashierRole?.memberCount).toBeGreaterThanOrEqual(1);
	});

	test("el cliente tipado resuelve endpoints del plugin", async () => {
		const authClient = createAuthClient({
			baseURL: "http://localhost:3000/api/auth",
			plugins: [rbacClient()],
			fetchOptions: {
				customFetchImpl: async (
					input: string | URL | Request,
					init?: RequestInit,
				) => auth.handler(new Request(input.toString(), init)),
			},
		});
		const res = await authClient.rbac.myPermissions({
			fetchOptions: {
				headers: Object.fromEntries(cashier.headers.entries()),
			},
		});
		expect(res.data?.permissions).toContain("sale:create");
	});

	test("anti-escalada: assignMembers no asigna roles con permisos que no tiene", async () => {
		const created = await auth.api.createRole({
			body: { name: "assigner-only", label: "Assigner only" },
			headers: admin.headers,
		});
		const assignerRoleId = created.role.id as string;
		await auth.api.updateRolePermissions({
			body: {
				roleId: assignerRoleId,
				permissions: [{ resource: "roles", action: "assignMembers" }],
			},
			headers: admin.headers,
		});
		const limited = await signUp("limited@test.local");
		limitedUserId = limited.user.id;
		await auth.api.setUserRoles({
			body: { userId: limited.user.id, roleIds: [assignerRoleId] },
			headers: admin.headers,
		});
		// Ni el rol admin ni cashier (sale:create, que limited no tiene) puede asignarlos.
		await expectThrows(() =>
			auth.api.setUserRoles({
				body: { userId: limited.user.id, roleIds: ["role-admin"] },
				headers: limited.headers,
			}),
		);
		await expectThrows(() =>
			auth.api.setUserRoles({
				body: { userId: limited.user.id, roleIds: ["role-cashier"] },
				headers: limited.headers,
			}),
		);
		// Sí puede asignar un rol cuyos permisos sí posee (assigner-only).
		const target = await signUp("assign-target@test.local");
		await auth.api.setUserRoles({
			body: { userId: target.user.id, roleIds: [] },
			headers: admin.headers,
		});
		await auth.api.setUserRoles({
			body: { userId: target.user.id, roleIds: [assignerRoleId] },
			headers: limited.headers,
		});
		await auth.api.setUserRoles({
			body: { userId: target.user.id, roleIds: [] },
			headers: admin.headers,
		});
	});

	test("excepciones por rol: restringen solo en ese rol y se restauran", async () => {
		const pedro = await signUp("pedro@test.local");
		const vet = await auth.api.createRole({
			body: { name: "vet-test", label: "Vet test" },
			headers: admin.headers,
		});
		const vetId = vet.role.id as string;
		const bothSales = [
			{ resource: "sale", action: "create" },
			{ resource: "sale", action: "refund" },
		];
		await auth.api.updateRolePermissions({
			body: { roleId: vetId, permissions: bothSales },
			headers: admin.headers,
		});
		await auth.api.setUserRoles({
			body: { userId: pedro.user.id, roleIds: [vetId] },
			headers: admin.headers,
		});
		// Fuera de catálogo, rol sin membresía y actor sin assignMembers: rechazado.
		await expectThrows(() =>
			auth.api.setRoleExclusions({
				body: {
					userId: pedro.user.id,
					roleId: vetId,
					exclusions: [{ resource: "sale", action: "delete" }],
				},
				headers: admin.headers,
			}),
		);
		await expectThrows(() =>
			auth.api.setRoleExclusions({
				body: {
					userId: pedro.user.id,
					roleId: "role-cashier",
					exclusions: [{ resource: "sale", action: "create" }],
				},
				headers: admin.headers,
			}),
		);
		await expectThrows(() =>
			auth.api.setRoleExclusions({
				body: {
					userId: pedro.user.id,
					roleId: vetId,
					exclusions: [{ resource: "sale", action: "refund" }],
				},
				headers: pedro.headers,
			}),
		);
		await auth.api.setRoleExclusions({
			body: {
				userId: pedro.user.id,
				roleId: vetId,
				exclusions: [{ resource: "sale", action: "refund" }],
			},
			headers: admin.headers,
		});
		const restricted = await auth.api.myPermissions({
			headers: pedro.headers,
		});
		expect(restricted.permissions).toContain("sale:create");
		expect(restricted.permissions).not.toContain("sale:refund");
		const listed = await auth.api.listRoleExclusions({
			query: { userId: pedro.user.id },
			headers: admin.headers,
		});
		expect(listed.exclusions).toEqual([
			{ roleId: vetId, resource: "sale", action: "refund" },
		]);
		// Quitar y re-agregar el permiso al rol no pierde la restricción.
		await auth.api.updateRolePermissions({
			body: {
				roleId: vetId,
				permissions: [{ resource: "sale", action: "create" }],
			},
			headers: admin.headers,
		});
		await auth.api.updateRolePermissions({
			body: { roleId: vetId, permissions: bothSales },
			headers: admin.headers,
		});
		expect(
			(await auth.api.myPermissions({ headers: pedro.headers })).permissions,
		).not.toContain("sale:refund");
		// Otro rol que concede refund => permitido (unión tras exclusiones).
		const vet2 = await auth.api.createRole({
			body: { name: "vet-test-2", label: "Vet test 2" },
			headers: admin.headers,
		});
		const vet2Id = vet2.role.id as string;
		await auth.api.updateRolePermissions({
			body: {
				roleId: vet2Id,
				permissions: [{ resource: "sale", action: "refund" }],
			},
			headers: admin.headers,
		});
		await auth.api.setUserRoles({
			body: { userId: pedro.user.id, roleIds: [vetId, vet2Id] },
			headers: admin.headers,
		});
		expect(
			(await auth.api.myPermissions({ headers: pedro.headers })).permissions,
		).toContain("sale:refund");
		// Quitar la membresía borra sus exclusiones; reasignar parte limpio.
		await auth.api.setUserRoles({
			body: { userId: pedro.user.id, roleIds: [vet2Id] },
			headers: admin.headers,
		});
		await auth.api.setUserRoles({
			body: { userId: pedro.user.id, roleIds: [vetId] },
			headers: admin.headers,
		});
		expect(
			(await auth.api.myPermissions({ headers: pedro.headers })).permissions,
		).toContain("sale:refund");
		// Restaurar explícitamente y anti-bloqueo vía exclusión.
		await auth.api.setRoleExclusions({
			body: {
				userId: pedro.user.id,
				roleId: vetId,
				exclusions: [{ resource: "sale", action: "refund" }],
			},
			headers: admin.headers,
		});
		await auth.api.setRoleExclusions({
			body: { userId: pedro.user.id, roleId: vetId, exclusions: [] },
			headers: admin.headers,
		});
		expect(
			(await auth.api.myPermissions({ headers: pedro.headers })).permissions,
		).toContain("sale:refund");
		// Sin otros holders de assignMembers, excluir al último admin está bloqueado.
		await auth.api.setUserRoles({
			body: { userId: limitedUserId, roleIds: [] },
			headers: admin.headers,
		});
		await expectThrows(() =>
			auth.api.setRoleExclusions({
				body: {
					userId: admin.user.id,
					roleId: "role-admin",
					exclusions: [{ resource: "roles", action: "assignMembers" }],
				},
				headers: admin.headers,
			}),
		);
	});
});
