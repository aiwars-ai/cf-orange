import { createCookieSessionStorage } from '@remix-run/cloudflare'
import invariant from 'tiny-invariant'
import type { Env } from './types/Env'

let sessionStorage: ReturnType<typeof createCookieSessionStorage> | null = null

export function getSessionStorage(env: Env) {
	if (!sessionStorage) {
		const SESSION_SECRET = env.SESSION_SECRET
		invariant(SESSION_SECRET, 'SESSION_SECRET must be set')

		sessionStorage = createCookieSessionStorage({
			// a Cookie from `createCookie` or the same CookieOptions to create one
			cookie: {
				name: '__session',
				secrets: [SESSION_SECRET],
				sameSite: true,
				httpOnly: true,
			},
		})
	}
	return sessionStorage
}

export function getSession(request: Request, env: Env) {
	return getSessionStorage(env).getSession(request.headers.get('Cookie'))
}

export function commitSession(session: any, env: Env) {
	return getSessionStorage(env).commitSession(session)
}

export function destroySession(session: any, env: Env) {
	return getSessionStorage(env).destroySession(session)
}
