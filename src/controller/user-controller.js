const {
  idRegisterSchema,
  loginSchema,
} = require("../validator/validator-user");
const createError = require("../utils/create-error.js");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const prisma = require("../model/prisma.js");
const crypto = require("crypto");

// แปลงสตริงเวลา (30s, 15m, 7d) -> milliseconds
function parseExpiryToMs(exp) {
  // รองรับ: s, m, h, d
  const m = String(exp).match(/^(\d+)\s*([smhd])$/i);
  if (!m) return 0;
  const n = parseInt(m[1], 10);
  const unit = m[2].toLowerCase();
  const mult = { s: 1000, m: 60 * 1000, h: 3600 * 1000, d: 24 * 3600 * 1000 }[
    unit
  ];
  return n * mult;
}

function cookieOpts(maxAgeMs) {
  return {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: maxAgeMs,
    // ...(COOKIE_DOMAIN ? { domain: COOKIE_DOMAIN } : {}),
  };
}
function generateAccessToken(userId, expires = process.env.JWT_ACCESS_EXPIRES) {
  const secret = process.env.JWT_ACCESS_SECRET;
  return jwt.sign({ userId }, secret, { expiresIn: expires });
}

async function saveRefreshToken(userId, token, ms) {
  const expiresAt = new Date(Date.now() + ms);
  return prisma.refreshtoken.create({
    data: { token, user_id: userId, expires_at: expiresAt },
  });
}

async function revokeToken(refreshToken) {
  const stored = await prisma.refreshtoken.findUnique({
    where: { token: refreshToken },
  });
  if (!stored) throw createError("Token not found", 404);
  await prisma.refreshtoken.update({
    where: { id: stored.id },
    data: { is_revoked: true, revoked_at: new Date() },
  });
}

async function revokeAllTokensForUser(userId) {
  await prisma.refreshtoken.updateMany({
    where: { user_id: userId, is_revoked: false },
    data: { is_revoked: true, revoked_at: new Date() },
  });
}

// ===================== CONTROLLERS =====================

exports.registerIdEmployee = async (req, res, next) => {
  try {
    const { value, error } = idRegisterSchema.validate(req.body, {
      abortEarly: false,
    });
    if (error) return next(error);

    const dup = await prisma.user.findFirst({
      where: { OR: [{ email: value.email }, { phone: value.phone }] },
      select: { email: true, phone: true },
    });
    if (dup) {
      if (dup.email === value.email)
        return next(createError("Email already exists", 400));
      if (dup.phone === value.phone)
        return next(createError("Phone number already exists.", 400));
    }

    const user = await prisma.user.create({
      data: {
        firstName: value.firstName,
        lastName: value.lastName,
        email: value.email.toLowerCase().trim(),
        phone: value.phone.trim(),
        password: await bcrypt.hash(value.password, 12),
        position: value.position,
        status: value.status ?? true,
      },
    });

    delete user.password;
    res.status(201).json({ message: "Created successfully", user });
  } catch (err) {
    next(err);
  }
};
exports.login = async (req, res, next) => {
  try {
    const { value, error } = loginSchema.validate(req.body);
    if (error) return next(error);
    const user = await prisma.user.findFirst({
      where: {
        AND: [
          { status: true },
          {
            OR: [
              { email: value.emailOrMobile },
              { phone: value.emailOrMobile },
            ],
          },
        ],
      },
    });
    if (!user) return next(createError("invalid credential", 400));
    const ok = await bcrypt.compare(value.password, user.password);
    if (!ok) return next(createError("invalid credential", 400));

    // === Access Token (JWT) ===
    const accessToken = generateAccessToken(
      user.id,
      process.env.JWT_ACCESS_EXPIRES
    );

    // === Refresh Token (JWT เก็บ DB) ===
    const refreshSecret = process.env.JWT_REFRESH_SECRET;
    const refreshToken = jwt.sign({ userId: user.id }, refreshSecret, {
      expiresIn: process.env.JWT_REFRESH_EXPIRES,
    });

    const accessMs = parseExpiryToMs(process.env.JWT_ACCESS_EXPIRES);
    const refreshMs = parseExpiryToMs(process.env.JWT_REFRESH_EXPIRES);

    await saveRefreshToken(user.id, refreshToken, refreshMs);

    // ตั้งคุกกี้
    res.cookie("accessToken", accessToken, cookieOpts(accessMs || 30 * 1000));
    res.cookie(
      "refreshToken",
      refreshToken,
      cookieOpts(refreshMs || 5 * 60 * 1000)
    );

    const { password, ...safeUser } = user;
    return res.status(200).json({ accessToken, user: safeUser });
  } catch (err) {
    next(err);
  }
};
exports.refreshToken = async (req, res) => {
  try {
    const rt = req.cookies?.refreshToken;
    if (!rt)
      return res.status(401).json({ message: "Refresh token is required" });

    const stored = await prisma.refreshtoken.findUnique({
      where: { token: rt },
      include: { user: true },
    });
    if (!stored || stored.is_revoked)
      return res
        .status(401)
        .json({ message: "Invalid or revoked refresh token" });

    if (new Date() > stored.expires_at) {
      await prisma.refreshtoken.update({
        where: { id: stored.id },
        data: { is_revoked: true, revoked_at: new Date() },
      });
      return res.status(401).json({ message: "Refresh token expired" });
    }

    if (!stored.user?.status)
      return res.status(401).json({ message: "User account is inactive" });

    // verify ลายเซ็น JWT refresh
    jwt.verify(rt, process.env.JWT_REFRESH_SECRET || "REFRESH_SECRET_DEV");

    // ออก access ใหม่ 1 นาที แล้ว "ไม่" ตั้งคุกกี้
    const newAccess = generateAccessToken(stored.user.id, "15m");
    return res.json({ accessToken: newAccess });
  } catch {
    return res
      .status(401)
      .json({ message: "Invalid or expired refresh token" });
  }
};
exports.logout = async (req, res, next) => {
  try {
    const rt = req.cookies["refreshToken"];
    if (rt) await revokeToken(rt);

    const clear = { ...cookieOpts(0) };
    res.clearCookie("accessToken", clear);
    res.clearCookie("refreshToken", clear);
    return res.json({ message: "Logged out successfully" });
  } catch (error) {
    next(error);
  }
};
exports.logoutAll = async (req, res, next) => {
  try {
    let userId = null;

    // 1) พยายามระบุตัวตนด้วย refresh cookie ก่อน (เชื่อถือได้กว่า)
    const rt = req.cookies?.refreshToken;
    if (rt) {
      const stored = await prisma.refreshtoken.findUnique({
        where: { token: rt },
      });
      if (stored) userId = stored.user_id;
    }

    // 2) ถ้ายังไม่ได้ ลองจาก access token header (ถ้ายังไม่หมดอายุ)
    if (!userId) {
      const h = req.headers.authorization || "";
      const at = h.startsWith("Bearer ") ? h.slice(7) : null;
      if (at) {
        try {
          const decoded = jwt.verify(
            at,
            process.env.JWT_ACCESS_SECRET || "ACCESS_SECRET_DEV"
          );
          userId = decoded.userId;
        } catch (_) {}
      }
    }

    // 3) ถ้าได้ userId → revoke ทุก refresh token ของ user คนนั้น
    if (userId) {
      await revokeAllTokensForUser(userId);
    }

    // 4) เคลียร์คุกกี้ (ต้องใช้ opts เดียวกับตอนตั้ง)
    const clear = { ...cookieOpts(0) };
    res.clearCookie("accessToken", clear);
    res.clearCookie("refreshToken", clear);

    return res.json({ message: "Logged out from all devices" });
  } catch (error) {
    next(error);
  }
};
exports.dataUser = async (req, res, next) => {
  try {
    // ต้องมี middleware auth เติม req.user.userId จาก access JWT มาก่อน
    const user = await prisma.user.findFirst({
      where: { id: req.user.userId },
    });
    if (!user) return next(createError("User not found", 404));
    const { password, ...safeUser } = user;
    res.status(200).json({ user: safeUser });
  } catch (error) {
    next(error);
  }
};
