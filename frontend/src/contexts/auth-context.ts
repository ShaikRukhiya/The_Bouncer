import { createContext } from 'react'
import type { Role } from '../types'

export interface AuthState {
  token: string | null
  role: Role | null
  setAuth: (token: string, role: Role) => void
  logout: () => void
}

export const AuthContext = createContext<AuthState | null>(null)
