import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import '@testing-library/jest-dom/vitest'
import { afterEach, describe, expect, it } from 'vitest'
import App from './App'

afterEach(cleanup)

describe('THE BOUNCER foundation', () => {
  it('renders the project identity', () => {
    render(<App />)

    expect(screen.getByRole('heading', { name: 'THE BOUNCER' })).toBeInTheDocument()
  })

  it('prefills the selected demo account email without bypassing password login', () => {
    render(<App />)

    fireEvent.change(screen.getByLabelText('Demo account'), { target: { value: 'admin' } })

    expect(screen.getByLabelText('Email')).toHaveValue('admin@example.com')
    expect(screen.getByLabelText('Password')).toHaveValue('')
  })
})
