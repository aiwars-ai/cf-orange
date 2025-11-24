import { redirect } from '@remix-run/cloudflare'
import { commitSession, getSession } from '~/session'
import { ACCESS_AUTHENTICATED_USER_EMAIL_HEADER } from './constants'
import type { Env } from '~/types/Env'

export async function setUsername(
	username: string,
	request: Request,
	env: Env,
	returnUrl: string = '/'
) {
	const session = await getSession(request, env)
	session.set('username', username)
	throw redirect(returnUrl, {
		headers: {
			'Set-Cookie': await commitSession(session, env),
		},
	})
}

/**
 * Utility for getting the username. In prod, this basically
 * just consists of getting the Cf-Access-Authenticated-User-Email
 * header, but in dev we allow manually setting this via the
 * username query param.
 */
export default async function getUsername(request: Request, env: Env) {
	const accessUsername = request.headers.get(
		ACCESS_AUTHENTICATED_USER_EMAIL_HEADER
	)
	if (accessUsername) return accessUsername

	const session = await getSession(request, env)
	const sessionUsername = session.get('username')
	if (typeof sessionUsername === 'string') return sessionUsername

	return null
}
