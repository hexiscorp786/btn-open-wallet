import { db } from './db.js';
import { config } from './config.js';
import { verifySession, signSession } from './lib/crypto.js';
import { unauthorized, forbidden, notFound } from './lib/util.js';
import { membership, getWallet } from './services/accounts.js';

export const COOKIE = 'el_session';

export function issueSession(res, user) {
  const exp = Math.floor(Date.now() / 1000) + config.sessionHours * 3600;
  const token = signSession({ sub: user.id, tv: user.token_version ?? 0, exp });
  res.cookie(COOKIE, token, { httpOnly: true, sameSite: 'lax', secure: config.isProd || config.origin.startsWith('https'), maxAge: config.sessionHours * 3600 * 1000, path: '/' });
  return token;
}

export async function authenticate(req, _res, next) {
  try {
    const bearer = req.headers.authorization?.startsWith('Bearer ') ? req.headers.authorization.slice(7) : null;
    const token = req.cookies?.[COOKIE] || bearer;
    const p = token && verifySession(token);
    if (p) {
      const u = await db.one('select id,email,name,role,token_version from users where id=$1', [p.sub]);
      if (u && u.token_version === p.tv) {
        req.user = u;
        req.viaCookie = !!req.cookies?.[COOKIE];
      }
    }
    next();
  } catch (e) { next(e); }
}

// Cookie-authenticated writes must carry a custom header. Browsers will not send it
// cross-site without a CORS pre-flight, which blocks cross-site request forgery.
export function csrfGuard(req, _res, next) {
  if (req.viaCookie && !['GET', 'HEAD', 'OPTIONS'].includes(req.method) && req.headers['x-requested-with'] !== 'BTNOpenWallet') {
    return next(forbidden('Missing X-Requested-With header'));
  }
  next();
}

export const requireUser = (req, _res, next) => (req.user ? next() : next(unauthorized()));
export const requireAdmin = (req, _res, next) => (!req.user ? next(unauthorized()) : req.user.role === 'admin' ? next() : next(forbidden('Administrator only')));

// /api/wallets/:wid/... — loads the wallet and the caller's role in it
export function walletAccess(...roles) {
  return async (req, _res, next) => {
    try {
      if (!req.user) return next(unauthorized());
      const wallet = await getWallet(req.params.wid);
      if (!wallet) return next(notFound('Wallet not found'));
      const m = await membership(wallet.id, req.user.id);
      if (!m) return next(notFound('Wallet not found'));
      if (roles.length && !roles.includes(m.role)) return next(forbidden(`This needs the ${roles.join(' or ')} role`));
      req.wallet = wallet;
      req.member = { ...m, user_id: req.user.id };
      next();
    } catch (e) { next(e); }
  };
}

export function errorHandler(err, req, res, _next) {
  if (err.status && err.status < 500) {
    return res.status(err.status).json({ error: { code: err.code || 'error', message: err.message, detail: err.detail } });
  }
  console.error(`[${req.method} ${req.path}]`, err);
  res.status(500).json({ error: { code: 'server_error', message: 'Something went wrong on our side. Please try again.' } });
}
