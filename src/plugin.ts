import type { BetterAuthPlugin } from "better-auth";
import { APIError } from "better-auth";
import { createAuthEndpoint, getSessionFromCtx } from "better-auth/api";
import { z } from "zod";

export interface RbacOptions {
	/** Catálogo de permisos posibles: recurso → acciones. Lo inyecta la app consumidora. */
	catalog: Record<string, readonly string[]>;
	/** Rol asignado a cada usuario recién creado, si existe en la BD. */
	defaultRoleId?: string;
}

interface Where {
	field: string;
	operator: string;
	value: unknown;
	connector?: string;
}

interface Adapter {
	findMany(input: {
		model: string;
		where?: Where[];
	}): Promise<Record<string, unknown>[]>;
	findOne(input: {
		model: string;
		where: Where[];
	}): Promise<Record<string, unknown> | null>;
	create(input: {
		model: string;
		data: Record<string, unknown>;
	}): Promise<Record<string, unknown>>;
	delete(input: { model: string; where: Where[] }): Promise<unknown>;
	deleteMany(input: { model: string; where: Where[] }): Promise<unknown>;
	transaction<R>(callback: (trx: Adapter) => Promise<R>): Promise<R>;
}

const eq = (field: string, value: unknown): Where[] => [
	{ field, operator: "eq", value, connector: "AND" },
];

const andEq = (
	field1: string,
	value1: unknown,
	field2: string,
	value2: unknown,
): Where[] => [
	{ field: field1, operator: "eq", value: value1, connector: "AND" },
	{ field: field2, operator: "eq", value: value2, connector: "AND" },
];

const asString = (value: unknown) =>
	typeof value === "string" ? value : String(value);

async function getEffectivePermissions(
	adapter: Adapter,
	userId: string,
): Promise<string[]> {
	const memberships = await adapter.findMany({
		model: "userRole",
		where: eq("userId", userId),
	});
	const roleIds = memberships.map((m) => asString(m.roleId));
	if (roleIds.length === 0) return [];
	const rows = await adapter.findMany({
		model: "rolePermission",
		where: [
			{ field: "roleId", operator: "in", value: roleIds, connector: "AND" },
		],
	});
	const exclusionRows = await adapter.findMany({
		model: "roleExclusion",
		where: eq("userId", userId),
	});
	const excluded = new Set(
		exclusionRows.map(
			(r) =>
				`${asString(r.roleId)}:${asString(r.resource)}:${asString(r.action)}`,
		),
	);
	return [
		...new Set(
			rows
				.filter(
					(r) =>
						!excluded.has(
							`${asString(r.roleId)}:${asString(r.resource)}:${asString(r.action)}`,
						),
				)
				.map((r) => `${asString(r.resource)}:${asString(r.action)}`),
		),
	];
}

async function assertPermission(
	adapter: Adapter,
	userId: string,
	resource: string,
	action: string,
) {
	const permissions = await getEffectivePermissions(adapter, userId);
	if (!permissions.includes(`${resource}:${action}`)) {
		throw new APIError("FORBIDDEN", { message: "Forbidden" });
	}
}

function assertInCatalog(
	catalog: Record<string, readonly string[]>,
	resource: string,
	action: string,
) {
	if (!catalog[resource]?.includes(action)) {
		throw new APIError("BAD_REQUEST", {
			message: `Permission not in catalog: ${resource}:${action}`,
		});
	}
}

async function requireActor(ctx: Parameters<typeof getSessionFromCtx>[0]) {
	const session = await getSessionFromCtx(ctx);
	if (!session) throw new APIError("UNAUTHORIZED", { message: "Unauthorized" });
	return {
		userId: asString(session.user.id),
		adapter: ctx.context.adapter as unknown as Adapter,
	};
}

interface HolderOverrides {
	rolePermissions?: Map<string, Set<string>>;
	userRoles?: Map<string, string[]>;
	/** Clave `${userId} ${roleId}` → permisos excluidos para ese par. */
	exclusions?: Map<string, Set<string>>;
}

async function findHolders(
	adapter: Adapter,
	permission: string,
	overrides?: HolderOverrides,
): Promise<Set<string>> {
	const sep = permission.indexOf(":");
	const resource = permission.slice(0, sep);
	const action = permission.slice(sep + 1);
	const permRows = await adapter.findMany({
		model: "rolePermission",
		where: eq("resource", resource),
	});
	const granting = new Set(
		permRows
			.filter((r) => asString(r.action) === action)
			.map((r) => asString(r.roleId)),
	);
	if (overrides?.rolePermissions) {
		for (const [roleId, set] of overrides.rolePermissions) {
			if (set.has(permission)) granting.add(roleId);
			else granting.delete(roleId);
		}
	}
	if (granting.size === 0) return new Set();

	let memberships = await adapter.findMany({
		model: "userRole",
		where: [
			{
				field: "roleId",
				operator: "in",
				value: [...granting],
				connector: "AND",
			},
		],
	});
	if (overrides?.userRoles) {
		memberships = memberships.filter(
			(m) => !overrides.userRoles?.has(asString(m.userId)),
		);
		for (const [userId, roleIds] of overrides.userRoles) {
			for (const roleId of roleIds) {
				if (granting.has(roleId)) memberships.push({ userId, roleId });
			}
		}
	}

	const exclusionRows = await adapter.findMany({
		model: "roleExclusion",
		where: andEq("resource", resource, "action", action),
	});
	const excluded = new Set(
		exclusionRows.map((r) => `${asString(r.userId)} ${asString(r.roleId)}`),
	);
	if (overrides?.exclusions) {
		for (const [pair, set] of overrides.exclusions) {
			excluded.delete(pair);
			if (set.has(permission)) excluded.add(pair);
		}
	}
	return new Set(
		memberships
			.filter(
				(m) => !excluded.has(`${asString(m.userId)} ${asString(m.roleId)}`),
			)
			.map((m) => asString(m.userId)),
	);
}

async function assertSurvives(
	adapter: Adapter,
	permission: string,
	overrides?: HolderOverrides,
) {
	if ((await findHolders(adapter, permission)).size === 0) return;
	if ((await findHolders(adapter, permission, overrides)).size === 0) {
		throw new APIError("BAD_REQUEST", {
			message: `At least one user must keep the ${permission} permission`,
		});
	}
}

export const rbac = (options: RbacOptions) => {
	const { catalog, defaultRoleId } = options;

	return {
		id: "rbac",

		schema: {
			role: {
				fields: {
					name: { type: "string", required: true, unique: true },
					label: { type: "string", required: true },
					isSystem: { type: "boolean", required: false, defaultValue: false },
				},
			},
			rolePermission: {
				fields: {
					roleId: {
						type: "string",
						required: true,
						references: { model: "role", field: "id", onDelete: "cascade" },
					},
					resource: { type: "string", required: true },
					action: { type: "string", required: true },
				},
			},
			userRole: {
				fields: {
					userId: {
						type: "string",
						required: true,
						references: { model: "user", field: "id", onDelete: "cascade" },
					},
					roleId: {
						type: "string",
						required: true,
						references: { model: "role", field: "id", onDelete: "cascade" },
					},
				},
			},
			roleExclusion: {
				fields: {
					userId: {
						type: "string",
						required: true,
						references: { model: "user", field: "id", onDelete: "cascade" },
					},
					roleId: {
						type: "string",
						required: true,
						references: { model: "role", field: "id", onDelete: "cascade" },
					},
					resource: { type: "string", required: true },
					action: { type: "string", required: true },
				},
			},
		},

		init(ctx) {
			const adapter = ctx.adapter as unknown as Adapter;
			return {
				options: {
					databaseHooks: {
						user: {
							create: {
								after: async (user) => {
									if (!defaultRoleId) return;
									const role = await adapter.findOne({
										model: "role",
										where: eq("id", defaultRoleId),
									});
									if (!role) return;
									await adapter.create({
										model: "userRole",
										data: { userId: user.id, roleId: defaultRoleId },
									});
								},
							},
						},
					},
				},
			};
		},

		endpoints: {
			listRoles: createAuthEndpoint(
				"/rbac/list-roles",
				{ method: "GET", requireHeaders: true },
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					await assertPermission(adapter, actorId, "roles", "view");

					const roles = await adapter.findMany({ model: "role" });
					const permissions = await adapter.findMany({
						model: "rolePermission",
					});
					const memberships = await adapter.findMany({ model: "userRole" });

					const permsByRole = new Map<
						string,
						{ resource: unknown; action: unknown }[]
					>();
					for (const p of permissions) {
						const roleId = asString(p.roleId);
						const list = permsByRole.get(roleId) ?? [];
						list.push({ resource: p.resource, action: p.action });
						permsByRole.set(roleId, list);
					}
					const memberCounts = new Map<string, number>();
					for (const m of memberships) {
						const roleId = asString(m.roleId);
						memberCounts.set(roleId, (memberCounts.get(roleId) ?? 0) + 1);
					}

					return ctx.json(
						roles.map((role) => ({
							id: role.id,
							name: role.name,
							label: role.label,
							isSystem: role.isSystem,
							permissions: permsByRole.get(asString(role.id)) ?? [],
							memberCount: memberCounts.get(asString(role.id)) ?? 0,
						})),
					);
				},
			),

			createRole: createAuthEndpoint(
				"/rbac/create-role",
				{
					method: "POST",
					requireHeaders: true,
					body: z.object({
						name: z
							.string()
							.min(2)
							.max(64)
							.regex(/^[a-z0-9][a-z0-9-]*$/, "Invalid role name"),
						label: z.string().min(1).max(128),
					}),
				},
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					await assertPermission(adapter, actorId, "roles", "create");

					const existing = await adapter.findOne({
						model: "role",
						where: eq("name", ctx.body.name),
					});
					if (existing) {
						throw new APIError("BAD_REQUEST", {
							message: "Role name already taken",
						});
					}
					const role = await adapter.create({
						model: "role",
						data: {
							name: ctx.body.name,
							label: ctx.body.label,
							isSystem: false,
						},
					});
					return ctx.json({ role });
				},
			),

			updateRolePermissions: createAuthEndpoint(
				"/rbac/update-role-permissions",
				{
					method: "POST",
					requireHeaders: true,
					body: z.object({
						roleId: z.string(),
						permissions: z.array(
							z.object({ resource: z.string(), action: z.string() }),
						),
					}),
				},
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					await assertPermission(
						adapter,
						actorId,
						"roles",
						"managePermissions",
					);

					const role = await adapter.findOne({
						model: "role",
						where: eq("id", ctx.body.roleId),
					});
					if (!role)
						throw new APIError("NOT_FOUND", { message: "Role not found" });

					const deduped = new Map<
						string,
						{ resource: string; action: string }
					>();
					for (const perm of ctx.body.permissions) {
						assertInCatalog(catalog, perm.resource, perm.action);
						deduped.set(`${perm.resource}:${perm.action}`, perm);
					}
					const nextPermissions = [...deduped.values()];
					const nextSet = new Set(
						nextPermissions.map((p) => `${p.resource}:${p.action}`),
					);

					const current = await adapter.findMany({
						model: "rolePermission",
						where: eq("roleId", ctx.body.roleId),
					});
					const currentSet = new Set(
						current.map((r) => `${asString(r.resource)}:${asString(r.action)}`),
					);
					const actorPermissions = new Set(
						await getEffectivePermissions(adapter, actorId),
					);
					for (const perm of nextSet) {
						if (!currentSet.has(perm) && !actorPermissions.has(perm)) {
							throw new APIError("FORBIDDEN", {
								message: "Cannot grant permissions you do not hold",
							});
						}
					}
					await adapter.transaction(async (trx) => {
						for (const key of [
							"roles:assignMembers",
							"roles:managePermissions",
						]) {
							if (!nextSet.has(key)) {
								await assertSurvives(trx, key, {
									rolePermissions: new Map([[ctx.body.roleId, nextSet]]),
								});
							}
						}
						await trx.deleteMany({
							model: "rolePermission",
							where: eq("roleId", ctx.body.roleId),
						});
						for (const perm of nextPermissions) {
							await trx.create({
								model: "rolePermission",
								data: {
									roleId: ctx.body.roleId,
									resource: perm.resource,
									action: perm.action,
								},
							});
						}
					});
					return ctx.json({
						success: true,
						roleId: ctx.body.roleId,
						permissions: nextPermissions,
					});
				},
			),

			deleteRole: createAuthEndpoint(
				"/rbac/delete-role",
				{
					method: "POST",
					requireHeaders: true,
					body: z.object({ roleId: z.string() }),
				},
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					await assertPermission(adapter, actorId, "roles", "delete");

					const role = await adapter.findOne({
						model: "role",
						where: eq("id", ctx.body.roleId),
					});
					if (!role)
						throw new APIError("NOT_FOUND", { message: "Role not found" });
					if (role.isSystem) {
						throw new APIError("BAD_REQUEST", {
							message: "Cannot delete a system role",
						});
					}
					await adapter.transaction(async (trx) => {
						const members = await trx.findMany({
							model: "userRole",
							where: eq("roleId", ctx.body.roleId),
						});
						if (members.length > 0) {
							throw new APIError("BAD_REQUEST", {
								message: "Role is assigned to members",
							});
						}
						await trx.deleteMany({
							model: "rolePermission",
							where: eq("roleId", ctx.body.roleId),
						});
						await trx.delete({
							model: "role",
							where: eq("id", ctx.body.roleId),
						});
					});
					return ctx.json({ success: true });
				},
			),

			setUserRoles: createAuthEndpoint(
				"/rbac/set-user-roles",
				{
					method: "POST",
					requireHeaders: true,
					body: z.object({
						userId: z.string(),
						roleIds: z.array(z.string()),
					}),
				},
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					await assertPermission(adapter, actorId, "roles", "assignMembers");

					const user = await adapter.findOne({
						model: "user",
						where: eq("id", ctx.body.userId),
					});
					if (!user)
						throw new APIError("NOT_FOUND", { message: "User not found" });

					const roleIds = [...new Set(ctx.body.roleIds)];
					const allRoles = await adapter.findMany({ model: "role" });
					const knownIds = new Set(allRoles.map((r) => r.id));
					if (roleIds.some((id) => !knownIds.has(id))) {
						throw new APIError("BAD_REQUEST", { message: "Unknown role id" });
					}

					const actorPermissions = new Set(
						await getEffectivePermissions(adapter, actorId),
					);
					if (roleIds.length > 0) {
						const assignedRows = await adapter.findMany({
							model: "rolePermission",
							where: [
								{
									field: "roleId",
									operator: "in",
									value: roleIds,
									connector: "AND",
								},
							],
						});
						for (const row of assignedRows) {
							const perm = `${asString(row.resource)}:${asString(row.action)}`;
							if (!actorPermissions.has(perm)) {
								throw new APIError("FORBIDDEN", {
									message:
										"Cannot assign a role with permissions you do not hold",
								});
							}
						}
					}

					const currentMemberships = await adapter.findMany({
						model: "userRole",
						where: eq("userId", ctx.body.userId),
					});
					const removedRoleIds = currentMemberships
						.map((m) => asString(m.roleId))
						.filter((roleId) => !roleIds.includes(roleId));

					await adapter.transaction(async (trx) => {
						for (const key of [
							"roles:assignMembers",
							"roles:managePermissions",
						]) {
							await assertSurvives(trx, key, {
								userRoles: new Map([[ctx.body.userId, roleIds]]),
							});
						}
						await trx.deleteMany({
							model: "userRole",
							where: eq("userId", ctx.body.userId),
						});
						for (const roleId of roleIds) {
							await trx.create({
								model: "userRole",
								data: { userId: ctx.body.userId, roleId },
							});
						}
						for (const roleId of removedRoleIds) {
							await trx.deleteMany({
								model: "roleExclusion",
								where: andEq("userId", ctx.body.userId, "roleId", roleId),
							});
						}
					});
					return ctx.json({ success: true, userId: ctx.body.userId, roleIds });
				},
			),

			listRoleMembers: createAuthEndpoint(
				"/rbac/list-role-members",
				{
					method: "GET",
					requireHeaders: true,
					query: z.object({ roleId: z.string() }),
				},
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					await assertPermission(adapter, actorId, "roles", "view");

					const role = await adapter.findOne({
						model: "role",
						where: eq("id", ctx.query.roleId),
					});
					if (!role)
						throw new APIError("NOT_FOUND", { message: "Role not found" });

					const memberships = await adapter.findMany({
						model: "userRole",
						where: eq("roleId", ctx.query.roleId),
					});
					const userIds = memberships.map((m) => m.userId);
					if (userIds.length === 0) return ctx.json({ members: [] });
					const users = await adapter.findMany({
						model: "user",
						where: [
							{ field: "id", operator: "in", value: userIds, connector: "AND" },
						],
					});
					return ctx.json({
						members: users.map((u) => ({
							id: u.id,
							name: u.name,
							email: u.email,
							image: u.image ?? null,
							emailVerified: u.emailVerified ?? false,
						})),
					});
				},
			),

			setRoleExclusions: createAuthEndpoint(
				"/rbac/set-role-exclusions",
				{
					method: "POST",
					requireHeaders: true,
					body: z.object({
						userId: z.string().min(1),
						roleId: z.string().min(1),
						exclusions: z.array(
							z.object({
								resource: z.string().min(1),
								action: z.string().min(1),
							}),
						),
					}),
				},
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					await assertPermission(adapter, actorId, "roles", "assignMembers");

					const user = await adapter.findOne({
						model: "user",
						where: eq("id", ctx.body.userId),
					});
					if (!user)
						throw new APIError("NOT_FOUND", { message: "User not found" });
					const role = await adapter.findOne({
						model: "role",
						where: eq("id", ctx.body.roleId),
					});
					if (!role)
						throw new APIError("NOT_FOUND", { message: "Role not found" });
					const membership = await adapter.findOne({
						model: "userRole",
						where: andEq("userId", ctx.body.userId, "roleId", ctx.body.roleId),
					});
					if (!membership) {
						throw new APIError("BAD_REQUEST", {
							message: "User does not have this role",
						});
					}
					const deduped = new Map<
						string,
						{ resource: string; action: string }
					>();
					for (const perm of ctx.body.exclusions) {
						assertInCatalog(catalog, perm.resource, perm.action);
						deduped.set(`${perm.resource}:${perm.action}`, perm);
					}
					const nextExclusions = [...deduped.values()];
					const nextSet = new Set(deduped.keys());
					const pair = `${ctx.body.userId} ${ctx.body.roleId}`;

					await adapter.transaction(async (trx) => {
						for (const key of [
							"roles:assignMembers",
							"roles:managePermissions",
						]) {
							if (nextSet.has(key)) {
								await assertSurvives(trx, key, {
									exclusions: new Map([[pair, nextSet]]),
								});
							}
						}
						await trx.deleteMany({
							model: "roleExclusion",
							where: andEq(
								"userId",
								ctx.body.userId,
								"roleId",
								ctx.body.roleId,
							),
						});
						for (const perm of nextExclusions) {
							await trx.create({
								model: "roleExclusion",
								data: {
									userId: ctx.body.userId,
									roleId: ctx.body.roleId,
									resource: perm.resource,
									action: perm.action,
								},
							});
						}
					});
					return ctx.json({
						success: true,
						userId: ctx.body.userId,
						roleId: ctx.body.roleId,
						exclusions: nextExclusions,
					});
				},
			),

			listRoleExclusions: createAuthEndpoint(
				"/rbac/list-role-exclusions",
				{
					method: "GET",
					requireHeaders: true,
					query: z.object({ userId: z.string().optional() }),
				},
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					const targetUserId = ctx.query.userId ?? actorId;
					if (targetUserId !== actorId) {
						await assertPermission(adapter, actorId, "roles", "view");
					}
					const rows = await adapter.findMany({
						model: "roleExclusion",
						where: eq("userId", targetUserId),
					});
					return ctx.json({
						exclusions: rows.map((r) => ({
							roleId: r.roleId,
							resource: r.resource,
							action: r.action,
						})),
					});
				},
			),

			myPermissions: createAuthEndpoint(
				"/rbac/my-permissions",
				{ method: "GET", requireHeaders: true },
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					return ctx.json({
						permissions: await getEffectivePermissions(adapter, actorId),
					});
				},
			),

			hasPermission: createAuthEndpoint(
				"/rbac/has-permission",
				{
					method: "POST",
					requireHeaders: true,
					body: z.object({
						resource: z.string(),
						action: z.string(),
						userId: z.string().optional(),
					}),
				},
				async (ctx) => {
					const { adapter, userId: actorId } = await requireActor(ctx);
					const targetUserId = ctx.body.userId ?? actorId;
					if (targetUserId !== actorId) {
						await assertPermission(adapter, actorId, "roles", "view");
					}
					if (!catalog[ctx.body.resource]?.includes(ctx.body.action)) {
						return ctx.json({ success: false });
					}
					const permissions = await getEffectivePermissions(
						adapter,
						targetUserId,
					);
					return ctx.json({
						success: permissions.includes(
							`${ctx.body.resource}:${ctx.body.action}`,
						),
					});
				},
			),
		},
	} satisfies BetterAuthPlugin;
};
