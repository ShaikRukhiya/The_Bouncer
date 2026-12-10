import { useState, type ReactNode } from 'react'
import type { Role } from '../types'
import { AuthContext } from './auth-context'

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setToken] = useState<string | null>(() => localStorage.getItem('bouncer_token'))
  const [role, setRole] = useState<Role | null>(() => localStorage.getItem('bouncer_role') as Role | null)

  const setAuth = (newToken: string, newRole: Role) => {
    localStorage.setItem('bouncer_token', newToken)
    localStorage.setItem('bouncer_role', newRole)
    setToken(newToken)
    setRole(newRole)
  }

  const logout = () => {
    localStorage.removeItem('bouncer_token')
    localStorage.removeItem('bouncer_role')
    setToken(null)
    setRole(null)
  }

  return <AuthContext.Provider value={{ token, role, setAuth, logout }}>{children}</AuthContext.Provider>
}
