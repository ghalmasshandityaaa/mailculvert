import { useState } from 'react'
import { ApiError } from './api'

/** For a change that the server makes only after it was told that the consequence is known. */
export function useAcknowledged(code: 'last_account' | 'last_project') {
  const [isNeeded, setNeeded] = useState(false)
  async function ask<T>(request: (acknowledged: boolean) => Promise<T>): Promise<T> {
    try {
      return await request(isNeeded)
    } catch (error) {
      if (error instanceof ApiError && error.code === code) setNeeded(true)
      throw error
    }
  }
  return [isNeeded, ask] as const
}
