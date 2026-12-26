import { api } from './api'
import type { PasskeyChallenge } from './types'

export const passkeysSupported = () => 'PublicKeyCredential' in window && 'parseRequestOptionsFromJSON' in PublicKeyCredential

type Wrapped = { publicKey: never }

/** What the server expects back: the answer of the authenticator beside the challenge it belongs to. */
export type PasskeyAnswer = { challenge: string; credential: unknown }

async function answer(challenge: string, ask: () => Promise<Credential | null>): Promise<PasskeyAnswer> {
  try {
    const credential = (await ask()) as PublicKeyCredential | null
    if (credential) return { challenge, credential: credential.toJSON() }
  } catch (cause) {
    // Browsers report a refusal, a timeout and an unknown device in the same way.
    if (cause instanceof DOMException && cause.name === 'InvalidStateError') throw new Error('This device already has a passkey here.', { cause })
  }
  throw new Error('The passkey was not used. Try again, or use another way.')
}

export async function askPasskey(): Promise<PasskeyAnswer> {
  const { challenge, options } = await api<PasskeyChallenge>('/session/passkey/challenge', { method: 'POST' })
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON((options as Wrapped).publicKey)
  return answer(challenge, () => navigator.credentials.get({ publicKey }))
}

export async function createPasskey(): Promise<PasskeyAnswer> {
  const { challenge, options } = await api<PasskeyChallenge>('/session/passkeys/challenge', { method: 'POST' })
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON((options as Wrapped).publicKey)
  return answer(challenge, () => navigator.credentials.create({ publicKey }))
}
