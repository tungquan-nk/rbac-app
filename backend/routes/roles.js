const express = require("express");
const Role = require("../models/Role");
const User = require("../models/User");
const Permission = require("../models/Permission");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions } = require("../utils/rbac");
const {
  fail,
  detail,
  notAllowedFields,
  isObjectId,
  parsePaging,
  parseSort,
  escapeRegex,
  pageMeta,
  roleView,
} = require("../utils/http");

const router = express.Router();
router.use(authenticate);

async function loadRole(req, res, next) {
  const { roleId } = req.params;
  const role = isObjectId(roleId) ? await Role.findById(roleId) : null;
  if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
  req.role = role;
  next();
}

const countUsers = (roleId) => User.countDocuments({ roles: roleId, status: { $ne: "deleted" } });

const permissionView = (p) => ({
  code: p.code,
  resource: p.resource,
  action: p.action,
  description: p.description,
});

async function checkPermissionList(perms) {
  if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string")) {
    return {
      status: 400,
      code: "VALIDATION_ERROR",
      message: "Dữ liệu đầu vào không hợp lệ.",
      details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")],
    };
  }
  const uniquePerms = [...new Set(perms)];
  const known = new Set((await Permission.find({ code: { $in: uniquePerms } })).map((p) => p.code));
  const unknown = uniquePerms.filter((p) => !known.has(p));
  if (unknown.length) {
    return {
      status: 400,
      code: "PERMISSION_NOT_FOUND",
      message: "Có mã quyền không tồn tại.",
      details: unknown.map((p) => detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)),
    };
  }
  return null;
}

// GET /roles
router.get("/", requirePermission("roles:read"), async (req, res) => {
  const q = req.query;
  const details = [];
  const { page, limit } = parsePaging(q, details);
  const sort = parseSort(q.sort || "name", ["name", "code", "createdAt"], details);
  if (details.length) {
    return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
  }

  const filter = {};
  if (q.q && String(q.q).trim()) {
    const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
    filter.$or = [{ name: re }, { code: re }];
  }

  const [items, totalItems] = await Promise.all([
    Role.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit),
    Role.countDocuments(filter),
  ]);
  const counts = await Promise.all(items.map((r) => countUsers(r._id)));

  res.json({
    data: items.map((r, i) => roleView(r, counts[i])),
    meta: pageMeta(page, limit, totalItems),
  });
});

// POST /roles
router.post("/", requirePermission("roles:create"), async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["code", "name", "description", "permissions"]);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  if (body.permissions !== undefined) {
    const err = await checkPermissionList(body.permissions);
    if (err) return fail(res, err.status, err.code, err.message, err.details);
  }

  const perms = [...new Set(body.permissions || [])];
  const missing = missingPermissions(perms, req.permissions);
  if (missing.length) {
    return fail(
      res,
      403,
      "PRIVILEGE_ESCALATION",
      `Không thể cấp quyền mà bạn không có: ${missing.join(", ")}.`
    );
  }

  if (body.code && (await Role.exists({ code: String(body.code).trim() }))) {
    return fail(res, 409, "ROLE_CODE_EXISTS", "Mã vai trò đã tồn tại.");
  }

  const role = await Role.create({
    code: body.code,
    name: body.name,
    description: body.description ?? null,
    isSystem: false,
    permissions: perms,
  });

  res.status(201).location(`${req.baseUrl}/${role._id}`).json(roleView(role, 0));
});

// GET /roles/:roleId
router.get("/:roleId", requirePermission("roles:read"), loadRole, async (req, res) => {
  const userCount = await countUsers(req.role._id);
  res.json(roleView(req.role, userCount));
});

// PATCH /roles/:roleId
router.patch("/:roleId", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["name", "description"]);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  for (const k of ["name", "description"]) {
    if (k in body) req.role[k] = body[k];
  }
  await req.role.save();

  const userCount = await countUsers(req.role._id);
  res.json(roleView(req.role, userCount));
});

// DELETE /roles/:roleId
router.delete("/:roleId", requirePermission("roles:delete"), loadRole, async (req, res) => {
  if (req.role.isSystem) {
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể xóa vai trò hệ thống.");
  }
  if ((await countUsers(req.role._id)) > 0) {
    return fail(res, 409, "ROLE_IN_USE", "Không thể xóa vai trò đang được gán cho người dùng.");
  }
  await req.role.deleteOne();
  res.status(204).end();
});

// GET /roles/:roleId/permissions
router.get("/:roleId/permissions", requirePermission("roles:read"), loadRole, async (req, res) => {
  const perms = await Permission.find({ code: { $in: req.role.permissions } }).sort({ resource: 1, code: 1 });
  res.json({
    data: perms.map(permissionView),
    meta: { totalItems: perms.length },
  });
});

// PUT /roles/:roleId/permissions
router.put("/:roleId/permissions", requirePermission("roles:update"), loadRole, async (req, res) => {
  const body = req.body || {};
  const details = notAllowedFields(body, ["permissions"]);
  if (details.length) {
    return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
  }

  const err = await checkPermissionList(body.permissions);
  if (err) return fail(res, err.status, err.code, err.message, err.details);

  if (req.role.isSystem) {
    return fail(res, 409, "SYSTEM_ROLE_PROTECTED", "Không thể thay đổi bộ quyền của vai trò hệ thống.");
  }

  const nextPerms = [...new Set(body.permissions)];
  const prevSet = new Set(req.role.permissions);
  const nextSet = new Set(nextPerms);
  const changedPerms = [
    ...nextPerms.filter((p) => !prevSet.has(p)),
    ...req.role.permissions.filter((p) => !nextSet.has(p)),
  ];

  const missing = missingPermissions(changedPerms, req.permissions);
  if (missing.length) {
    return fail(
      res,
      403,
      "PRIVILEGE_ESCALATION",
      `Không thể thay đổi quyền mà bạn không có: ${missing.join(", ")}.`
    );
  }

  req.role.permissions = nextPerms;
  await req.role.save();

  const userCount = await countUsers(req.role._id);
  res.json(roleView(req.role, userCount));
});

module.exports = router;
